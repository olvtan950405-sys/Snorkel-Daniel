"""Black-box test kit for the attestgate topology attestation gate.

The kit never links or imports the Go tool. It synthesizes fresh RelayCast snapshots
(a GraphML topology, FFprobe records, a signer key ring, and per-edge Ed25519
signatures), runs the compiled binary, and compares its stdout against an independent
Python reimplementation of the attestation contract, byte for byte. Ed25519 keys and
signatures are minted per run with `openssl`; the canonicalization, digests, and Merkle
folding are pure standard library, so fixture-specific or hard-coded output cannot pass.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

TOOL = os.environ.get("ATTESTGATE_BIN", "/app/bin/attestgate")
NETWORK = "relaycast-mainnet"

# SubjectPublicKeyInfo DER prefix for an Ed25519 public key; the raw 32-byte key follows.
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


# --------------------------------------------------------------------------- #
# base64url + openssl-backed Ed25519 primitives
# --------------------------------------------------------------------------- #
def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str):
    try:
        s = s.strip()
        pad = "=" * (-len(s) % 4)
        return base64.urlsafe_b64decode(s + pad)
    except Exception:
        return None


def _openssl(args) -> bytes:
    return subprocess.run(["openssl", *args], check=True, capture_output=True).stdout


def ed25519_keygen(work: Path, name: str):
    """Generate an Ed25519 key pair; return (priv_pem_path, raw_32byte_pubkey)."""
    priv = work / f"{name}.pem"
    _openssl(["genpkey", "-algorithm", "ed25519", "-out", str(priv)])
    der = _openssl(["pkey", "-in", str(priv), "-pubout", "-outform", "DER"])
    return priv, der[-32:]


def ed25519_sign(priv: Path, work: Path, msg: bytes) -> bytes:
    m = work / "s_msg.bin"
    s = work / "s_sig.bin"
    m.write_bytes(msg)
    _openssl(["pkeyutl", "-sign", "-inkey", str(priv), "-rawin", "-in", str(m), "-out", str(s)])
    return s.read_bytes()


def ed25519_verify(pub_raw: bytes, msg: bytes, sig: bytes, work: Path) -> bool:
    """Independent verification: reconstruct the SPKI from the ring's raw key and let
    openssl check the signature. Rejects any signature over a different message."""
    if len(pub_raw) != 32 or len(sig) != 64:
        return False
    pub = work / "v_pub.der"
    m = work / "v_msg.bin"
    s = work / "v_sig.bin"
    pub.write_bytes(ED25519_SPKI_PREFIX + pub_raw)
    m.write_bytes(msg)
    s.write_bytes(sig)
    r = subprocess.run(
        ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER",
         "-inkey", str(pub), "-rawin", "-in", str(m), "-sigfile", str(s)],
        capture_output=True)
    return r.returncode == 0


# --------------------------------------------------------------------------- #
# Canonicalization, digests, attestation message, Merkle (independent oracle)
# --------------------------------------------------------------------------- #
def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def duration_micros(s: str):
    if not isinstance(s, str) or not re.fullmatch(r"[0-9]+\.[0-9]{6}", s):
        return None
    ip, fr = s.split(".")
    return int(ip) * 1_000_000 + int(fr)


def parse_size(v):
    if _is_int(v):
        return v if v >= 0 else None
    if isinstance(v, str) and re.fullmatch(r"[0-9]+", v):
        return int(v)
    return None


def is_permutation(streams) -> bool:
    n = len(streams)
    seen = [False] * n
    for r in streams:
        i = r["index"]
        if i < 0 or i >= n or seen[i]:
            return False
        seen[i] = True
    return True


def parse_probe(path: Path, segment: str):
    """Reimplements the contract's FFprobe validity rules. Returns a normalized record
    or None when the probe is missing or invalid."""
    try:
        obj = json.loads(Path(path).read_text())
    except Exception:
        return None
    if not isinstance(obj, dict):
        return None
    seg = obj.get("segment")
    if not isinstance(seg, str) or seg != segment:
        return None
    fmt = obj.get("format")
    if not isinstance(fmt, dict):
        return None
    fn = fmt.get("format_name")
    if not isinstance(fn, str) or fn != "mpegts":
        return None
    micros = duration_micros(fmt.get("duration"))
    if micros is None:
        return None
    if "size" not in fmt:
        return None
    size = parse_size(fmt["size"])
    if size is None:
        return None
    nb = fmt.get("nb_streams")
    if not _is_int(nb):
        return None
    streams = obj.get("streams")
    if not isinstance(streams, list) or len(streams) == 0:
        return None
    recs = []
    for s in streams:
        if not isinstance(s, dict):
            return None
        idx = s.get("index")
        if not _is_int(idx):
            return None
        ct = s.get("codec_type")
        if ct not in ("video", "audio"):
            return None
        cn = s.get("codec_name")
        if not isinstance(cn, str) or cn == "":
            return None
        pk = s.get("packets")
        if not _is_int(pk) or pk < 0:
            return None
        by = s.get("bytes")
        if not _is_int(by) or by < 0:
            return None
        recs.append({"index": idx, "type": ct, "codec": cn, "packets": pk, "bytes": by})
    if nb != len(recs):
        return None
    if not is_permutation(recs):
        return None
    if sum(1 for r in recs if r["type"] == "video") != 1:
        return None
    return {"segment": segment, "dur_micros": micros, "size": size, "streams": recs}


def canonical_probe(pr: dict) -> bytes:
    streams = sorted(pr["streams"], key=lambda r: r["index"])
    obj = {
        "duration_ms": pr["dur_micros"] // 1000,
        "format": "mpegts",
        "segment": pr["segment"],
        "size": pr["size"],
        "streams": [
            {"bytes": r["bytes"], "codec": r["codec"], "index": r["index"],
             "packets": r["packets"], "type": r["type"]}
            for r in streams
        ],
    }
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def probe_digest_hex(pr: dict) -> str:
    return hashlib.sha256(canonical_probe(pr)).hexdigest()


def attestation_message(network: str, e: dict, digest_hex: str) -> bytes:
    return ("relaycast-attest-v1\n" + network + "\n" + e["id"] + "\n" +
            e["source"] + "\n" + e["target"] + "\n" + e["segment"] + "\n" +
            digest_hex + "\n").encode("ascii")


def _mth(leaves) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1
    while (k << 1) < n:
        k <<= 1
    return hashlib.sha256(b"\x01" + _mth(leaves[:k]) + _mth(leaves[k:])).digest()


def merkle_root_hex(leaves) -> str:
    return _mth(leaves).hex()


# --------------------------------------------------------------------------- #
# GraphML + key ring parsing (independent oracle)
# --------------------------------------------------------------------------- #
def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_topology(path: Path):
    try:
        root = ET.parse(path).getroot()
    except Exception:
        return []
    keyname = {}
    for el in root.iter():
        if _local(el.tag) == "key":
            kid = el.get("id")
            if kid is not None:
                keyname[kid] = el.get("attr.name")
    graph = next((el for el in root.iter() if _local(el.tag) == "graph"), None)
    if graph is None:
        return []
    nodes = {el.get("id") for el in graph if _local(el.tag) == "node" and el.get("id")}

    edges = []
    seen = set()
    for el in graph:
        if _local(el.tag) != "edge":
            continue
        eid = el.get("id") or ""
        if eid == "" or eid in seen:
            continue
        seen.add(eid)
        source = el.get("source") or ""
        target = el.get("target") or ""
        attrs: dict = {}
        for ch in el:
            if _local(ch.tag) != "data":
                continue
            name = keyname.get(ch.get("key"))
            if name is None:
                continue
            attrs.setdefault(name, []).append((ch.text or "").strip())
        seg = attrs["segment"][0] if attrs.get("segment") else ""
        signer = attrs["signer"][0] if attrs.get("signer") else ""
        broken = (source == "" or target == "" or source not in nodes or target not in nodes or
                  len(attrs.get("segment", [])) != 1 or len(attrs.get("signer", [])) != 1 or
                  seg == "" or signer == "")
        edges.append({"id": eid, "source": source, "target": target,
                      "segment": seg, "signer": signer, "broken": broken})
    return edges


def load_keyring(path: Path) -> dict:
    out: dict = {}
    try:
        data = json.loads(Path(path).read_text())
    except Exception:
        return out
    for k in data.get("keys", []):
        if not isinstance(k, dict):
            continue
        kid = k.get("id")
        if not isinstance(kid, str) or kid == "" or kid in out:
            continue
        if k.get("alg") != "ed25519":
            continue
        raw = b64url_decode(k.get("key", ""))
        if raw is None or len(raw) != 32:
            continue
        out[kid] = raw
    return out


# --------------------------------------------------------------------------- #
# Snapshot builder
# --------------------------------------------------------------------------- #
def _xml_attr(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def _xml_text(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class Snapshot:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.probes = self.root / "probes"
        self.sigs = self.root / "sigs"
        self.work = self.root / "work"
        for d in (self.probes, self.sigs, self.work):
            d.mkdir(parents=True, exist_ok=True)
        self.topo_path = self.root / "topology.graphml"
        self.keyring_path = self.root / "keyring.json"
        self.network = NETWORK
        self._nodes: list[str] = []
        self._nodeset: set = set()
        self._edges: list[dict] = []
        self._keys: list[dict] = []
        self._signers: dict[str, dict] = {}

    # --- nodes / signers ----------------------------------------------------
    def add_node(self, nid: str) -> "Snapshot":
        if nid not in self._nodeset:
            self._nodeset.add(nid)
            self._nodes.append(nid)
        return self

    def add_signer(self, sid: str) -> str:
        priv, pub_raw = ed25519_keygen(self.work, sid)
        self._signers[sid] = {"priv": priv, "pub_raw": pub_raw}
        self._keys.append({"id": sid, "alg": "ed25519", "key": b64url(pub_raw)})
        return sid

    def add_keyring_entry(self, entry: dict) -> None:
        self._keys.append(entry)

    # --- probes -------------------------------------------------------------
    def make_probe(self, segment: str, *, streams=None, duration: str = "6.000000",
                   size="188752", nb_streams=None) -> dict:
        if streams is None:
            streams = [
                {"index": 0, "codec_type": "video", "codec_name": "h264",
                 "packets": 300, "bytes": 150000},
                {"index": 1, "codec_type": "audio", "codec_name": "aac",
                 "packets": 280, "bytes": 38000},
            ]
        if nb_streams is None:
            nb_streams = len(streams)
        return {"segment": segment,
                "format": {"format_name": "mpegts", "duration": duration,
                           "size": size, "nb_streams": nb_streams},
                "streams": streams}

    def write_probe(self, segment: str, record: dict) -> None:
        (self.probes / f"{segment}.json").write_text(json.dumps(record, indent=2) + "\n")

    # --- edges --------------------------------------------------------------
    def add_edge(self, eid, source: str, target: str, segment: str, signer: str,
                 *, datas=None) -> None:
        if datas is None:
            datas = [("segment", segment), ("signer", signer)]
        self._edges.append({"id": eid, "source": source, "target": target, "datas": datas})

    # --- signatures ---------------------------------------------------------
    def put_sig(self, eid: str, sig_b64: str) -> None:
        (self.sigs / f"{eid}.sig").write_text(sig_b64 + "\n")

    def sign_edge(self, eid: str, signer_id: str, message: bytes) -> bytes:
        sig = ed25519_sign(self._signers[signer_id]["priv"], self.work, message)
        self.put_sig(eid, b64url(sig))
        return sig

    def pathless_message(self, eid: str, segment: str) -> bytes:
        """The endpoint-blind message a forger signs to exploit a verifier that fails to
        bind the edge path. A correct tool reconstructs the full message and rejects it."""
        pr = parse_probe(self.probes / f"{segment}.json", segment)
        assert pr is not None, f"probe {segment} is not valid; cannot build its message"
        digest = probe_digest_hex(pr)
        return ("relaycast-attest-v1\n" + self.network + "\n" + eid + "\n" +
                segment + "\n" + digest + "\n").encode("ascii")

    def sign_pathless(self, eid: str, signer: str, segment: str) -> None:
        self.sign_edge(eid, signer, self.pathless_message(eid, segment))

    def correct_message(self, eid: str, source: str, target: str, segment: str) -> bytes:
        pr = parse_probe(self.probes / f"{segment}.json", segment)
        assert pr is not None, f"probe {segment} is not valid; cannot build its message"
        digest = probe_digest_hex(pr)
        return attestation_message(
            self.network,
            {"id": eid, "source": source, "target": target, "segment": segment},
            digest)

    # --- high-level convenience --------------------------------------------
    def attested_edge(self, eid: str, source: str, target: str, segment: str,
                      signer: str, **probe_kw) -> None:
        """Add nodes, a valid probe, an edge, and a correct signature for it."""
        self.add_node(source)
        self.add_node(target)
        self.write_probe(segment, self.make_probe(segment, **probe_kw))
        self.add_edge(eid, source, target, segment, signer)
        self.sign_edge(eid, signer, self.correct_message(eid, source, target, segment))

    # --- commit / run -------------------------------------------------------
    def _render_graphml(self) -> str:
        lines = ['<?xml version="1.0" encoding="UTF-8"?>',
                 '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
                 '  <key id="d_seg" for="edge" attr.name="segment" attr.type="string"/>',
                 '  <key id="d_signer" for="edge" attr.name="signer" attr.type="string"/>',
                 '  <graph edgedefault="directed">']
        for n in self._nodes:
            lines.append(f'    <node id="{_xml_attr(n)}"/>')
        for e in self._edges:
            if e["id"] is None:
                lines.append(f'    <edge source="{_xml_attr(e["source"])}" '
                             f'target="{_xml_attr(e["target"])}">')
            else:
                lines.append(f'    <edge id="{_xml_attr(e["id"])}" '
                             f'source="{_xml_attr(e["source"])}" '
                             f'target="{_xml_attr(e["target"])}">')
            for name, val in e["datas"]:
                keyid = {"segment": "d_seg", "signer": "d_signer"}.get(name, name)
                lines.append(f'      <data key="{keyid}">{_xml_text(val)}</data>')
            lines.append('    </edge>')
        lines.append('  </graph>')
        lines.append('</graphml>')
        return "\n".join(lines) + "\n"

    def commit(self) -> "Snapshot":
        self.topo_path.write_text(self._render_graphml())
        self.keyring_path.write_text(json.dumps({"keys": self._keys}, indent=2) + "\n")
        return self

    def env(self, network=None) -> dict:
        e = os.environ.copy()
        e["TOPOLOGY_PATH"] = str(self.topo_path)
        e["PROBES_DIR"] = str(self.probes)
        e["KEYRING_PATH"] = str(self.keyring_path)
        e["SIGS_DIR"] = str(self.sigs)
        e["ATTEST_NETWORK"] = self.network if network is None else network
        return e

    def run(self, network=None) -> bytes:
        r = subprocess.run([TOOL], capture_output=True, env=self.env(network), timeout=60)
        assert r.returncode == 0, f"tool exited {r.returncode}: {r.stderr.decode(errors='replace')}"
        return r.stdout


# --------------------------------------------------------------------------- #
# Independent oracle
# --------------------------------------------------------------------------- #
def canon_report(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def classify_edge(e: dict, snap: Snapshot, keys: dict, network: str):
    if e["broken"]:
        return "broken_edge", None
    pr = parse_probe(snap.probes / f"{e['segment']}.json", e["segment"])
    if pr is None:
        return "bad_probe", None
    if e["signer"] not in keys:
        return "unknown_signer", None
    sig_path = snap.sigs / f"{e['id']}.sig"
    if not sig_path.exists():
        return "missing_signature", None
    sig = b64url_decode(sig_path.read_text())
    if sig is None:
        return "missing_signature", None
    msg = attestation_message(network, e, probe_digest_hex(pr))
    if not ed25519_verify(keys[e["signer"]], msg, sig, snap.work):
        return "bad_signature", None
    return "attested", msg


def oracle(snap: Snapshot, network=None) -> dict:
    network = snap.network if network is None else network
    edges = sorted(parse_topology(snap.topo_path), key=lambda e: e["id"])
    keys = load_keyring(snap.keyring_path)

    results = []
    leaves = []
    for e in edges:
        status, msg = classify_edge(e, snap, keys, network)
        results.append({"edge": e["id"], "segment": e["segment"], "signer": e["signer"],
                        "source": e["source"], "status": status, "target": e["target"]})
        if status == "attested":
            leaves.append(msg)

    summary: dict = {}
    for r in results:
        summary[r["status"]] = summary.get(r["status"], 0) + 1
    ok = len(results) > 0 and all(r["status"] == "attested" for r in results)

    return {"edges": results, "merkle_root": merkle_root_hex(leaves),
            "network": network, "ok": ok, "summary": summary}


def run_and_expect(snap: Snapshot, network=None):
    net = snap.network if network is None else network
    expected = canon_report(oracle(snap, net))
    actual = snap.run(net)
    return actual, expected, json.loads(actual)
