"""Black-box test kit for the fwverify firmware-update verifier.

The kit never links or imports the C tool. It synthesizes fresh fixtures (a
release Ed25519 key pair, component image files, a device state file, and a signed
manifest), runs the compiled binary, and compares its stdout against an
independent Python reimplementation of the verification contract. Keys, digests,
and versions are minted per run, so fixture-specific or hard-coded output cannot
pass.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

TOOL = os.environ.get("FWVERIFY_BIN", "/app/bin/fwverify")

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canon(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _run(argv, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, **kwargs)


# --------------------------------------------------------------------------- #
# Signing / fixtures
# --------------------------------------------------------------------------- #
def gen_keypair(work: Path, maintainers: Path, key_id: str) -> Path:
    maintainers.mkdir(parents=True, exist_ok=True)
    key = work / f"{key_id}.key"
    pub = maintainers / f"{key_id}.pub"
    _run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(key)], check=True)
    _run(["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(pub)], check=True)
    return key


def sign(key: Path, payload: bytes, work: Path) -> str:
    raw = work / "sig.raw"
    payfile = work / "sig.payload"
    payfile.write_bytes(payload)
    _run(["openssl", "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(payfile),
          "-out", str(raw)], check=True)
    return base64.b64encode(raw.read_bytes()).decode("ascii")


def write_signed_manifest(path: Path, key: Path, work: Path, *, signer: str, version: str,
                          min_from: str, components, tamper_body=None) -> None:
    """`components` is a list of (name, file, oid, size)."""
    lines = ["# fwverify manifest v1", f"version {version}", f"min_from {min_from}"]
    for name, file, oid, size in components:
        lines.append(f"component {name} {file} sha256:{oid} {size}")
    lines.append(f"signer {signer}")
    payload = "".join(line + "\n" for line in lines)
    sig = sign(key, payload.encode("utf-8"), work)
    if tamper_body is not None:
        payload = tamper_body(payload)
    path.write_text(payload + f"signature {sig}\n")


def make_bundle(root: Path, *, version: str = "2.0.0", min_from: str = "1.0.0",
                installed: str = "1.5.0", components=None) -> SimpleNamespace:
    """Build a coherent bundle. `components` is a list of (name, bytes); the file
    name defaults to the component name. Returns handles for tampering."""
    if components is None:
        components = [("boot.img", b"BOOT-IMAGE-DEFAULT-CONTENT")]
    root.mkdir(parents=True, exist_ok=True)
    work = root / "work"
    work.mkdir(exist_ok=True)
    maintainers = root / "maintainers"
    bundle = root / "bundle"
    bundle.mkdir(exist_ok=True)
    device_state = root / "device-state"
    device_state.write_text(f"installed {installed}\n")

    key = gen_keypair(work, maintainers, "relkey")

    manifest_comps = []
    meta = []
    for name, data in components:
        (bundle / name).write_bytes(data)
        oid, size = sha256_hex(data), len(data)
        manifest_comps.append((name, name, oid, size))
        meta.append(SimpleNamespace(name=name, file=name, oid=oid, size=size, data=data))

    write_signed_manifest(bundle / "manifest", key, work, signer="relkey", version=version,
                          min_from=min_from, components=manifest_comps)

    return SimpleNamespace(root=root, work=work, maintainers=maintainers, bundle=bundle,
                           device_state=device_state, key=key, version=version,
                           min_from=min_from, installed=installed, components=meta,
                           manifest_comps=manifest_comps)


# --------------------------------------------------------------------------- #
# Independent oracle
# --------------------------------------------------------------------------- #
def semver_cmp(a: str, b: str) -> int:
    ta = tuple(int(x) for x in a.split("."))
    tb = tuple(int(x) for x in b.split("."))
    return (ta > tb) - (ta < tb)


def read_installed(device_state: Path) -> str:
    if device_state.is_file():
        for line in device_state.read_text().split("\n"):
            m = re.match(r"^installed (\S+)$", line)
            if m and VERSION_RE.match(m.group(1)):
                return m.group(1)
    return "0.0.0"


def parse_manifest(text: str):
    lines = text.split("\n")
    while lines and lines[-1] == "":
        lines.pop()
    if not lines:
        return None
    m = re.match(r"^signature (\S+)$", lines[-1])
    if not m:
        return None
    signature = m.group(1)
    payload = "".join(line + "\n" for line in lines[:-1])
    version = min_from = signer = None
    comps = []
    for line in lines[:-1]:
        if line == "" or line.startswith("#"):
            continue
        kv = re.match(r"^(\S+)\s+(.*)$", line)
        if not kv:
            return None
        key, rest = kv.group(1), kv.group(2)
        if key == "version":
            if not VERSION_RE.match(rest):
                return None
            version = rest
        elif key == "min_from":
            if not VERSION_RE.match(rest):
                return None
            min_from = rest
        elif key == "component":
            r = re.match(r"^(\S+)\s+(\S+)\s+sha256:([0-9a-fA-F]+)\s+(\d+)$", rest)
            if not r:
                return None
            comps.append({"name": r.group(1), "file": r.group(2),
                          "oid": r.group(3), "size": int(r.group(4))})
        elif key == "signer":
            signer = rest
        else:
            return None
    if version is None or min_from is None or signer is None:
        return None
    return {"version": version, "min_from": min_from, "signer": signer,
            "signature": signature, "payload": payload, "components": comps}


def verify_sig(pub: Path, payload: str, sig_b64: str, work: Path) -> bool:
    if not pub.is_file():
        return False
    try:
        raw = base64.b64decode(sig_b64)
    except Exception:
        return False
    payfile = work / "orc.payload"
    sigfile = work / "orc.sig"
    payfile.write_bytes(payload.encode("utf-8"))
    sigfile.write_bytes(raw)
    r = _run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub),
              "-rawin", "-in", str(payfile), "-sigfile", str(sigfile)])
    return r.returncode == 0


def _iter_files(bundle: Path):
    for dirpath, _dirs, files in os.walk(bundle):
        for name in files:
            yield (Path(dirpath) / name).relative_to(bundle).as_posix()


def scan_conflicts(bundle: Path) -> bool:
    for rel in _iter_files(bundle):
        data = (bundle / rel).read_text(errors="replace")
        for line in data.split("\n"):
            if line.startswith("<<<<<<<") or line.startswith(">>>>>>>") \
                    or line.startswith("|||||||") or line == "=======":
                return True
    return False


def check_component(bundle: Path, comp: dict) -> str:
    f = bundle / comp["file"]
    if not f.is_file():
        return "missing"
    data = f.read_bytes()
    if len(data) != comp["size"]:
        return "size_mismatch"
    if sha256_hex(data) != comp["oid"].lower():
        return "sha_mismatch"
    return "ok"


def _resp(ok, reason, installed="0.0.0", version="", signer="", components=None):
    return {"components": components or [], "installed": installed, "ok": ok,
            "reason": reason, "signer": signer, "version": version}


def oracle(bundle: Path, maintainers: Path, device_state: Path, work: Path) -> dict:
    installed = read_installed(device_state)
    mpath = bundle / "manifest"
    if not mpath.is_file():
        return _resp(False, "manifest_missing", installed)
    man = parse_manifest(mpath.read_text())
    if man is None:
        return _resp(False, "malformed_manifest", installed)
    pub = maintainers / (man["signer"] + ".pub")
    if not verify_sig(pub, man["payload"], man["signature"], work):
        return _resp(False, "signature_invalid", installed, version=man["version"],
                     signer=man["signer"])
    if scan_conflicts(bundle):
        return _resp(False, "conflict_markers", installed, version=man["version"],
                     signer=man["signer"])
    comps_out = []
    bad = False
    for comp in man["components"]:
        status = check_component(bundle, comp)
        if status != "ok":
            bad = True
        comps_out.append({"name": comp["name"], "status": status})
    comps_out.sort(key=lambda c: c["name"])
    if bad:
        return _resp(False, "component_mismatch", installed, version=man["version"],
                     signer=man["signer"], components=comps_out)
    newer = semver_cmp(man["version"], installed) > 0
    floor_ok = semver_cmp(installed, man["min_from"]) >= 0
    if not (newer and floor_ok):
        return _resp(False, "version_rejected", installed, version=man["version"],
                     signer=man["signer"], components=comps_out)
    return _resp(True, "verified", installed, version=man["version"],
                 signer=man["signer"], components=comps_out)


# --------------------------------------------------------------------------- #
# Driving the compiled tool
# --------------------------------------------------------------------------- #
def call_tool(bundle: Path, maintainers: Path, device_state: Path) -> bytes:
    env = os.environ.copy()
    env["MAINTAINERS_DIR"] = str(maintainers)
    env["DEVICE_STATE"] = str(device_state)
    r = subprocess.run([TOOL, str(bundle)], capture_output=True, env=env, timeout=30)
    assert r.returncode == 0, f"tool exited {r.returncode}: {r.stderr.decode(errors='replace')}"
    return r.stdout


def run_and_expect(scn):
    expected = oracle(scn.bundle, scn.maintainers, scn.device_state, scn.work)
    actual = call_tool(scn.bundle, scn.maintainers, scn.device_state)
    return actual, canon(expected), expected
