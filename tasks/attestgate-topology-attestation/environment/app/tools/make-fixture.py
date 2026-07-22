#!/usr/bin/env python3
"""Build the shipped default fixture under /app/data.

Constructs a small, internally consistent RelayCast snapshot: a three-node relay ring,
one FFprobe record per relayed segment, a signer key ring, and a correct Ed25519
signature for every edge, so a correctly repaired tool attests all three edges and
reports ok=true. Ed25519 key generation and signing are delegated to `openssl`;
everything else uses the Python standard library. Nothing is fetched from the network
and no Go compiler is required.

This script is standalone: it reimplements the contract's canonicalization and
attestation message so the signatures match what the tool reconstructs.
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile

NETWORK = "relaycast-mainnet"
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def openssl(args, **kw):
    return subprocess.run(["openssl", *args], check=True, capture_output=True, **kw)


def keygen(work, name):
    priv = os.path.join(work, f"{name}.pem")
    openssl(["genpkey", "-algorithm", "ed25519", "-out", priv])
    der = openssl(["pkey", "-in", priv, "-pubout", "-outform", "DER"]).stdout
    return priv, der[-32:]


def sign(priv, work, msg: bytes) -> bytes:
    m = os.path.join(work, "m.bin")
    s = os.path.join(work, "s.bin")
    with open(m, "wb") as fh:
        fh.write(msg)
    openssl(["pkeyutl", "-sign", "-inkey", priv, "-rawin", "-in", m, "-out", s])
    with open(s, "rb") as fh:
        return fh.read()


def duration_micros(dur: str) -> int:
    ip, fr = dur.split(".")
    return int(ip) * 1_000_000 + int(fr)


def canonical_probe(record: dict) -> bytes:
    fmt = record["format"]
    streams = sorted(record["streams"], key=lambda r: r["index"])
    obj = {
        "duration_ms": duration_micros(fmt["duration"]) // 1000,
        "format": "mpegts",
        "segment": record["segment"],
        "size": int(fmt["size"]),
        "streams": [
            {"bytes": r["bytes"], "codec": r["codec_name"], "index": r["index"],
             "packets": r["packets"], "type": r["codec_type"]}
            for r in streams
        ],
    }
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def probe_digest_hex(record: dict) -> str:
    return hashlib.sha256(canonical_probe(record)).hexdigest()


def attestation_message(edge: dict, digest_hex: str) -> bytes:
    return ("relaycast-attest-v1\n" + NETWORK + "\n" + edge["id"] + "\n" +
            edge["source"] + "\n" + edge["target"] + "\n" + edge["segment"] + "\n" +
            digest_hex + "\n").encode("ascii")


def make_probe(segment, streams):
    return {"segment": segment,
            "format": {"format_name": "mpegts", "duration": "6.000000",
                       "size": "188752", "nb_streams": len(streams)},
            "streams": streams}


def main() -> int:
    data = sys.argv[1] if len(sys.argv) > 1 else "/app/data"
    probes = os.path.join(data, "probes")
    sigs = os.path.join(data, "sigs")
    os.makedirs(probes, exist_ok=True)
    os.makedirs(sigs, exist_ok=True)

    work = tempfile.mkdtemp()

    nodes = ["relay-a", "relay-b", "relay-c"]
    signers = {}
    keyring = {"keys": []}
    for sid in nodes:
        priv, pub = keygen(work, sid)
        signers[sid] = priv
        keyring["keys"].append({"id": sid, "alg": "ed25519", "key": b64url(pub)})

    streams = [
        {"index": 0, "codec_type": "video", "codec_name": "h264", "packets": 300, "bytes": 150000},
        {"index": 1, "codec_type": "audio", "codec_name": "aac", "packets": 280, "bytes": 38000},
    ]
    edges = [
        {"id": "e1", "source": "relay-a", "target": "relay-b", "segment": "seg-1", "signer": "relay-a"},
        {"id": "e2", "source": "relay-b", "target": "relay-c", "segment": "seg-2", "signer": "relay-b"},
        {"id": "e3", "source": "relay-c", "target": "relay-a", "segment": "seg-3", "signer": "relay-c"},
    ]

    for e in edges:
        record = make_probe(e["segment"], streams)
        with open(os.path.join(probes, e["segment"] + ".json"), "w") as fh:
            json.dump(record, fh, indent=2)
            fh.write("\n")
        msg = attestation_message(e, probe_digest_hex(record))
        sig = sign(signers[e["signer"]], work, msg)
        with open(os.path.join(sigs, e["id"] + ".sig"), "w") as fh:
            fh.write(b64url(sig) + "\n")

    with open(os.path.join(data, "keyring.json"), "w") as fh:
        json.dump(keyring, fh, indent=2)
        fh.write("\n")

    lines = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
             '  <key id="d_seg" for="edge" attr.name="segment" attr.type="string"/>',
             '  <key id="d_signer" for="edge" attr.name="signer" attr.type="string"/>',
             '  <graph edgedefault="directed">']
    for n in nodes:
        lines.append(f'    <node id="{n}"/>')
    for e in edges:
        lines.append(f'    <edge id="{e["id"]}" source="{e["source"]}" target="{e["target"]}">')
        lines.append(f'      <data key="d_seg">{e["segment"]}</data>')
        lines.append(f'      <data key="d_signer">{e["signer"]}</data>')
        lines.append('    </edge>')
    lines.append('  </graph>')
    lines.append('</graphml>')
    with open(os.path.join(data, "topology.graphml"), "w") as fh:
        fh.write("\n".join(lines) + "\n")

    print(f"sample fixture built under {data}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
