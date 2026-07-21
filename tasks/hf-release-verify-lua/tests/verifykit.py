"""Black-box test kit for the verifyd release-verification service.

The kit never imports the Lua service. It synthesizes fresh fixtures (a maintainer
Ed25519 key pair, a bare upstream git remote holding LFS pointer blobs, an LFS
object store, and a signed release bundle), launches the compiled service over
HTTP, and compares its response against an independent Python reimplementation of
the verification contract. Because every fixture — keys, commit ids, object
hashes — is minted per run, fixture-specific or hard-coded responses cannot pass.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

LUA = shutil.which("lua5.4") or "lua5.4"
MAIN = "/app/src/main.lua"

# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git_env() -> dict:
    env = os.environ.copy()
    env.update(
        GIT_AUTHOR_NAME="kit",
        GIT_AUTHOR_EMAIL="kit@example.invalid",
        GIT_COMMITTER_NAME="kit",
        GIT_COMMITTER_EMAIL="kit@example.invalid",
        GIT_AUTHOR_DATE="2026-03-01T00:00:00 +0000",
        GIT_COMMITTER_DATE="2026-03-01T00:00:00 +0000",
    )
    return env


def _run(argv, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, **kwargs)


def canon(obj) -> bytes:
    """Canonical JSON matching the service: sorted keys, compact, trailing \\n."""
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def pointer_text(oid: str, size: int) -> str:
    return f"version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {size}\n"


# --------------------------------------------------------------------------- #
# Signing and fixture construction
# --------------------------------------------------------------------------- #
def gen_keypair(work: Path, maintainers: Path, key_id: str) -> Path:
    """Generate an Ed25519 key pair; write <key_id>.pub into the trust store and
    return the private key path (kept only in the work dir)."""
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


def write_signed_lock(path: Path, key: Path, work: Path, *, signer: str, repo: str,
                      ref, lfs, tamper_body=None) -> None:
    """Write a signed deps.lock. `ref` is (name, commit); `lfs` is a list of
    (path, oid, size). `tamper_body`, if given, mutates the payload text *after*
    signing so the stored signature no longer matches."""
    lines = ["# verifyd lockfile v1", f"repo {repo}", f"ref {ref[0]} {ref[1]}"]
    for p, oid, size in lfs:
        lines.append(f"lfs {p} sha256:{oid} {size}")
    lines.append(f"signer {signer}")
    payload = "".join(line + "\n" for line in lines)
    sig = sign(key, payload.encode("utf-8"), work)
    if tamper_body is not None:
        payload = tamper_body(payload)
    path.write_text(payload + f"signature {sig}\n")


def build_remote(work: Path, tree: dict) -> tuple[Path, str]:
    """Create a source repo whose files are `tree` (name -> text), commit it, and
    return (bare_repo_path, commit_sha)."""
    src = work / "src"
    if src.exists():
        shutil.rmtree(src)
    src.mkdir(parents=True)
    for name, content in tree.items():
        (src / name).write_text(content)
    env = _git_env()
    _run(["git", "-C", str(src), "init", "-q", "-b", "main"], env=env, check=True)
    _run(["git", "-C", str(src), "add", "-A"], env=env, check=True)
    _run(["git", "-C", str(src), "commit", "-q", "-m", "publish"], env=env, check=True)
    head = _run(["git", "-C", str(src), "rev-parse", "HEAD"], env=env, check=True)
    commit = head.stdout.decode().strip()
    bare = work / "model-remote.git"
    if bare.exists():
        shutil.rmtree(bare)
    _run(["git", "clone", "-q", "--bare", str(src), str(bare)], env=env, check=True)
    return bare, commit


def make_release(root: Path, *, object_bytes: bytes = b"MINILM-WEIGHTS-DEFAULT",
                 second: bool = False) -> SimpleNamespace:
    """Build a coherent, cleanly-verifiable release and return its handles."""
    root.mkdir(parents=True, exist_ok=True)
    work = root / "work"
    work.mkdir(exist_ok=True)
    maintainers = root / "maintainers"
    store = root / "lfs-store"
    store.mkdir(parents=True, exist_ok=True)
    bundle = root / "bundle"
    bundle.mkdir(exist_ok=True)

    key = gen_keypair(work, maintainers, "relmaint")

    oid = sha256_hex(object_bytes)
    size = len(object_bytes)
    (store / oid).write_bytes(object_bytes)
    tree = {"weights.bin": pointer_text(oid, size), "config.json": '{"arch":"MiniLM"}\n'}
    lfs = [("weights.bin", oid, size)]

    if second:
        obj2 = object_bytes + b"-tokenizer"
        oid2 = sha256_hex(obj2)
        (store / oid2).write_bytes(obj2)
        tree["tokenizer.bin"] = pointer_text(oid2, len(obj2))
        lfs.append(("tokenizer.bin", oid2, len(obj2)))

    remote, commit = build_remote(work, tree)
    (bundle / "serving.toml").write_text('model_repo = "demo/minilm"\nendpoint = "/embed"\n')
    write_signed_lock(bundle / "deps.lock", key, work, signer="relmaint", repo="demo/minilm",
                      ref=("refs/heads/main", commit), lfs=lfs)

    return SimpleNamespace(root=root, work=work, maintainers=maintainers, store=store,
                           bundle=bundle, key=key, oid=oid, size=size, object_bytes=object_bytes,
                           remote=remote, commit=commit, lfs=lfs)


# --------------------------------------------------------------------------- #
# Independent Python oracle (a reimplementation of the contract)
# --------------------------------------------------------------------------- #
def parse_lockfile(text: str):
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
    repo, signer, ref = "", None, None
    lfs = []
    for line in lines[:-1]:
        if line == "" or line.startswith("#"):
            continue
        kv = re.match(r"^(\S+)\s+(.*)$", line)
        if not kv:
            return None
        key, rest = kv.group(1), kv.group(2)
        if key == "repo":
            repo = rest
        elif key == "ref":
            r = re.match(r"^(\S+)\s+([0-9a-fA-F]+)$", rest)
            if not r:
                return None
            ref = {"name": r.group(1), "commit": r.group(2)}
        elif key == "lfs":
            r = re.match(r"^(\S+)\s+sha256:([0-9a-fA-F]+)\s+(\d+)$", rest)
            if not r:
                return None
            lfs.append({"path": r.group(1), "oid": r.group(2), "size": int(r.group(3))})
        elif key == "signer":
            signer = rest
        else:
            return None
    if ref is None or signer is None:
        return None
    return {"repo": repo, "ref": ref, "lfs": lfs, "signer": signer,
            "signature": signature, "payload": payload}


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
            full = Path(dirpath) / name
            yield full.relative_to(bundle).as_posix()


def scan_conflicts(bundle: Path):
    markers = []
    for rel in _iter_files(bundle):
        data = (bundle / rel).read_text(errors="replace")
        for line in data.split("\n"):
            if line.startswith("<<<<<<<") or line.startswith(">>>>>>>") \
                    or line.startswith("|||||||") or line == "=======":
                markers.append(rel)
                break
    return sorted(markers)


def resolve_ref(remote: Path, refname: str):
    r = _run(["git", "ls-remote", str(remote), refname], env=_git_env())
    for line in r.stdout.decode().splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == refname:
            return parts[0]
    return None


def check_lfs(remote: Path, store: Path, commit: str, path: str, oid: str, size: int) -> str:
    r = _run(["git", "--git-dir=" + str(remote), "cat-file", "-p", f"{commit}:{path}"],
             env=_git_env())
    ptr_oid = ptr_size = None
    if r.returncode == 0:
        text = r.stdout.decode(errors="replace")
        mo = re.search(r"oid sha256:([0-9a-fA-F]+)", text)
        ms = re.search(r"size (\d+)", text)
        if mo and ms:
            ptr_oid, ptr_size = mo.group(1), int(ms.group(1))
    if ptr_oid != oid or ptr_size != size:
        return "pointer_mismatch"
    obj = store / oid
    if not obj.is_file():
        return "object_missing"
    data = obj.read_bytes()
    if sha256_hex(data) != oid or len(data) != size:
        return "object_mismatch"
    return "ok"


def _resp(ok, reason, repo="", signer="", ref="", conflicts=None, artifacts=None):
    return {"ok": ok, "reason": reason, "repo": repo, "signer": signer, "ref": ref,
            "conflicts": conflicts or [], "artifacts": artifacts or []}


def oracle(bundle: Path, maintainers: Path, remote: Path, store: Path, work: Path) -> dict:
    lockpath = bundle / "deps.lock"
    if not lockpath.is_file():
        return _resp(False, "lockfile_missing")
    lock = parse_lockfile(lockpath.read_text())
    if lock is None:
        return _resp(False, "malformed_lockfile")
    pub = maintainers / (lock["signer"] + ".pub")
    if not verify_sig(pub, lock["payload"], lock["signature"], work):
        return _resp(False, "signature_invalid", repo=lock["repo"], signer=lock["signer"])
    conflicts = scan_conflicts(bundle)
    if conflicts:
        return _resp(False, "conflict_markers", repo=lock["repo"], signer=lock["signer"],
                     conflicts=conflicts)
    actual = resolve_ref(remote, lock["ref"]["name"])
    if actual is None:
        ref_status = "missing"
    elif actual != lock["ref"]["commit"]:
        ref_status = "mismatch"
    else:
        ref_status = "ok"
    artifacts = []
    bad = False
    for entry in lock["lfs"]:
        status = check_lfs(remote, store, lock["ref"]["commit"], entry["path"],
                           entry["oid"], entry["size"])
        if status != "ok":
            bad = True
        artifacts.append({"name": entry["path"], "status": status})
    artifacts.sort(key=lambda a: a["name"])
    if ref_status != "ok":
        return _resp(False, "ref_mismatch", repo=lock["repo"], signer=lock["signer"],
                     ref=ref_status, artifacts=artifacts)
    if bad:
        return _resp(False, "artifact_mismatch", repo=lock["repo"], signer=lock["signer"],
                     ref=ref_status, artifacts=artifacts)
    return _resp(True, "verified", repo=lock["repo"], signer=lock["signer"],
                 ref=ref_status, artifacts=artifacts)


# --------------------------------------------------------------------------- #
# Driving the live service
# --------------------------------------------------------------------------- #
def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_port(port: int, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(0.3)
        try:
            probe.connect(("127.0.0.1", port))
            probe.close()
            return True
        except OSError:
            time.sleep(0.05)
        finally:
            probe.close()
    return False


def call_service(bundle: Path, maintainers: Path, remote: Path, store: Path,
                 method: str = "POST", path: str = "/verify-lock", raw_body=None):
    """Launch the service with the given fixture env, issue one request, and
    return (status_code, body_bytes)."""
    port = _free_port()
    env = os.environ.copy()
    env.update(
        VERIFYD_HOST="127.0.0.1",
        VERIFYD_PORT=str(port),
        MAINTAINERS_DIR=str(maintainers),
        MODEL_REMOTE=str(remote),
        LFS_STORE=str(store),
    )
    proc = subprocess.Popen([LUA, MAIN], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        if not _wait_port(port):
            proc.terminate()
            try:
                _, err = proc.communicate(timeout=2)
            except Exception:
                err = b""
            raise AssertionError(f"service did not start on port {port}: {err!r}")
        body = raw_body if raw_body is not None else json.dumps({"bundle": str(bundle)}).encode()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        conn.request(method, path, body=body,
                     headers={"Content-Type": "application/json", "Content-Length": str(len(body))})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, data
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run_and_expect(scn) -> tuple[bytes, bytes, dict]:
    """Run the live service and the oracle on a scenario; return (actual_body,
    expected_body, expected_dict)."""
    expected = oracle(scn.bundle, scn.maintainers, scn.remote, scn.store, scn.work)
    status, actual = call_service(scn.bundle, scn.maintainers, scn.remote, scn.store)
    assert status == 200, f"unexpected HTTP status {status}: {actual!r}"
    return actual, canon(expected), expected
