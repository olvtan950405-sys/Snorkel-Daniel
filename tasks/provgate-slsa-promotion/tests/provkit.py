"""Black-box test kit for the provgate release-promotion verifier.

The kit never links or imports the Go tool. It synthesizes fresh fixtures (a
release Ed25519 key pair, artifact files, a builder allowlist, a production state
file, and a signed provenance), runs the compiled binary, and compares its stdout
against an independent Python reimplementation of the verification contract. Keys,
digests, and versions are minted per run, so fixture-specific or hard-coded output
cannot pass.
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

TOOL = os.environ.get("PROVGATE_BIN", "/app/bin/provgate")

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
DEFAULT_BUILDER = "https://ci.acme.example/prod-builder@v1"


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canon(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _run(argv, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, **kwargs)


# --------------------------------------------------------------------------- #
# Signing / fixtures
# --------------------------------------------------------------------------- #
def gen_keypair(work: Path, keystore: Path, key_id: str) -> Path:
    keystore.mkdir(parents=True, exist_ok=True)
    key = work / f"{key_id}.key"
    pub = keystore / f"{key_id}.pub"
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


def write_signed_provenance(path: Path, key: Path, work: Path, *, signer: str, builder: str,
                            version: str, min_promoted: str, artifacts, tamper_body=None) -> None:
    """`artifacts` is a list of (name, path, oid, size)."""
    lines = ["# provgate provenance v1", f"builder {builder}",
             f"source_version {version}", f"min_promoted {min_promoted}"]
    for name, apath, oid, size in artifacts:
        lines.append(f"artifact {name} {apath} sha256:{oid} {size}")
    lines.append(f"signer {signer}")
    payload = "".join(line + "\n" for line in lines)
    sig = sign(key, payload.encode("utf-8"), work)
    if tamper_body is not None:
        payload = tamper_body(payload)
    path.write_text(payload + f"signature {sig}\n")


def make_bundle(root: Path, *, version: str = "2.0.0", min_promoted: str = "1.0.0",
                promoted: str = "1.5.0", builder: str = DEFAULT_BUILDER,
                allowed=None, artifacts=None) -> SimpleNamespace:
    """Build a coherent bundle. `artifacts` is a list of (name, bytes); the file
    path defaults to the artifact name. Returns handles for tampering."""
    if artifacts is None:
        artifacts = [("app.tar", b"RELEASE-ARTIFACT-DEFAULT-CONTENT")]
    if allowed is None:
        allowed = [DEFAULT_BUILDER]
    root.mkdir(parents=True, exist_ok=True)
    work = root / "work"
    work.mkdir(exist_ok=True)
    keystore = root / "keystore"
    bundle = root / "bundle"
    bundle.mkdir(exist_ok=True)
    promoted_state = root / "promoted-state"
    promoted_state.write_text(f"promoted {promoted}\n")
    allowed_builders = root / "allowed-builders"
    allowed_builders.write_text(
        "# trusted build systems\n" + "".join(b + "\n" for b in allowed))

    key = gen_keypair(work, keystore, "relkey")

    prov_arts = []
    meta = []
    for name, data in artifacts:
        (bundle / name).write_bytes(data)
        oid, size = sha256_hex(data), len(data)
        prov_arts.append((name, name, oid, size))
        meta.append(SimpleNamespace(name=name, path=name, oid=oid, size=size, data=data))

    write_signed_provenance(bundle / "provenance", key, work, signer="relkey", builder=builder,
                            version=version, min_promoted=min_promoted, artifacts=prov_arts)

    return SimpleNamespace(root=root, work=work, keystore=keystore, bundle=bundle,
                           promoted_state=promoted_state, allowed_builders=allowed_builders,
                           key=key, version=version, min_promoted=min_promoted,
                           promoted=promoted, builder=builder, artifacts=meta,
                           prov_arts=prov_arts)


# --------------------------------------------------------------------------- #
# Independent oracle
# --------------------------------------------------------------------------- #
def semver_cmp(a: str, b: str) -> int:
    ta = tuple(int(x) for x in a.split("."))
    tb = tuple(int(x) for x in b.split("."))
    return (ta > tb) - (ta < tb)


def read_promoted(state: Path) -> str:
    if state.is_file():
        for line in state.read_text().split("\n"):
            if line.startswith("promoted "):
                v = line[len("promoted "):]
                return v if VERSION_RE.match(v) else "0.0.0"
    return "0.0.0"


def read_allowed(path: Path):
    allowed = set()
    if path.is_file():
        for line in path.read_text().split("\n"):
            trimmed = line.strip()
            if trimmed == "" or trimmed.startswith("#"):
                continue
            allowed.add(trimmed)
    return allowed


def parse_provenance(text: str):
    lines = text.split("\n")
    while lines and lines[-1] == "":
        lines.pop()
    if not lines:
        return None
    if not lines[-1].startswith("signature "):
        return None
    signature = lines[-1][len("signature "):]
    if signature == "" or " " in signature:
        return None
    payload = "".join(line + "\n" for line in lines[:-1])
    builder = version = min_promoted = signer = None
    arts = []
    for line in lines[:-1]:
        if line == "" or line.startswith("#"):
            continue
        kv = re.match(r"^(\S+)[ \t]+(.*)$", line)
        if not kv:
            return None
        key, rest = kv.group(1), kv.group(2)
        if key == "builder":
            builder = rest
        elif key == "source_version":
            if not VERSION_RE.match(rest):
                return None
            version = rest
        elif key == "min_promoted":
            if not VERSION_RE.match(rest):
                return None
            min_promoted = rest
        elif key == "artifact":
            r = re.match(r"^(\S+)\s+(\S+)\s+sha256:([0-9a-fA-F]+)\s+(\d+)$", rest)
            if not r:
                return None
            arts.append({"name": r.group(1), "path": r.group(2),
                         "oid": r.group(3), "size": int(r.group(4))})
        elif key == "signer":
            signer = rest
        else:
            return None
    if builder is None or version is None or min_promoted is None or signer is None:
        return None
    return {"builder": builder, "version": version, "min_promoted": min_promoted,
            "signer": signer, "signature": signature, "payload": payload, "artifacts": arts}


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


def check_artifact(bundle: Path, art: dict) -> str:
    f = bundle / art["path"]
    if not f.is_file():
        return "missing"
    data = f.read_bytes()
    if len(data) != art["size"]:
        return "size_mismatch"
    if sha256_hex(data) != art["oid"].lower():
        return "sha_mismatch"
    return "ok"


def _resp(ok, reason, promoted="0.0.0", builder="", signer="", version="", artifacts=None):
    return {"artifacts": artifacts or [], "builder": builder, "ok": ok,
            "promoted": promoted, "reason": reason, "signer": signer, "version": version}


def oracle(bundle: Path, keystore: Path, allowed_builders: Path, promoted_state: Path,
           work: Path) -> dict:
    promoted = read_promoted(promoted_state)
    ppath = bundle / "provenance"
    if not ppath.is_file():
        return _resp(False, "provenance_missing", promoted)
    prov = parse_provenance(ppath.read_text())
    if prov is None:
        return _resp(False, "malformed_provenance", promoted)
    pub = keystore / (prov["signer"] + ".pub")
    ident = dict(promoted=promoted, builder=prov["builder"], signer=prov["signer"],
                 version=prov["version"])
    if not verify_sig(pub, prov["payload"], prov["signature"], work):
        return _resp(False, "signature_invalid", **ident)
    if prov["builder"] not in read_allowed(allowed_builders):
        return _resp(False, "untrusted_builder", **ident)
    if scan_conflicts(bundle):
        return _resp(False, "conflict_markers", **ident)
    arts_out = []
    bad = False
    for art in prov["artifacts"]:
        status = check_artifact(bundle, art)
        if status != "ok":
            bad = True
        arts_out.append({"name": art["name"], "status": status})
    arts_out.sort(key=lambda c: c["name"])
    if bad:
        return _resp(False, "artifact_mismatch", **ident, artifacts=arts_out)
    newer = semver_cmp(prov["version"], promoted) > 0
    floor_ok = semver_cmp(promoted, prov["min_promoted"]) >= 0
    if not (newer and floor_ok):
        return _resp(False, "version_rejected", **ident, artifacts=arts_out)
    return _resp(True, "verified", **ident, artifacts=arts_out)


# --------------------------------------------------------------------------- #
# Driving the compiled tool
# --------------------------------------------------------------------------- #
def call_tool(bundle: Path, keystore: Path, allowed_builders: Path, promoted_state: Path) -> bytes:
    env = os.environ.copy()
    env["KEYSTORE_DIR"] = str(keystore)
    env["ALLOWED_BUILDERS"] = str(allowed_builders)
    env["PROMOTED_STATE"] = str(promoted_state)
    r = subprocess.run([TOOL, str(bundle)], capture_output=True, env=env, timeout=30)
    assert r.returncode == 0, f"tool exited {r.returncode}: {r.stderr.decode(errors='replace')}"
    return r.stdout


def run_and_expect(scn):
    expected = oracle(scn.bundle, scn.keystore, scn.allowed_builders, scn.promoted_state, scn.work)
    actual = call_tool(scn.bundle, scn.keystore, scn.allowed_builders, scn.promoted_state)
    return actual, canon(expected), expected
