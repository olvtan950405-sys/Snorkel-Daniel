"""Black-box verifier for the verifyd release-verification service.

Every case mints a fresh maintainer key, upstream remote, LFS store, and signed
bundle, launches the compiled Lua service over HTTP, and compares its response to
an independent Python reimplementation of the contract (see verifykit). Nothing
is hard-codeable: keys, commit ids, and object hashes differ every run.
"""

from __future__ import annotations

import http.client
import json
import os
import random
import subprocess
from pathlib import Path

import pytest

import verifykit as kit

APP = Path(os.environ.get("APP_DIR", "/app"))


# --------------------------------------------------------------------------- #
# Happy path and response shape
# --------------------------------------------------------------------------- #
def test_clean_release_verifies(tmp_path: Path) -> None:
    """A correctly signed bundle whose ref and artifact match the remote verifies."""
    scn = kit.make_release(tmp_path)
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "verified" and obj["ok"] is True
    assert obj["artifacts"] == [{"name": "weights.bin", "status": "ok"}]
    assert actual == expected


def test_response_is_canonical_json(tmp_path: Path) -> None:
    """The body is canonical JSON: sorted keys, compact separators, one trailing newline."""
    scn = kit.make_release(tmp_path)
    actual, expected, _ = kit.run_and_expect(scn)
    assert actual.endswith(b"\n") and not actual.endswith(b"\n\n")
    assert b", " not in actual and b": " not in actual
    parsed = json.loads(actual)
    assert kit.canon(parsed) == actual  # already canonical
    assert actual == expected


def test_multiple_artifacts_all_reported(tmp_path: Path) -> None:
    """Every pinned artifact appears in the response, sorted by name."""
    scn = kit.make_release(tmp_path, second=True)
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "verified"
    assert [a["name"] for a in obj["artifacts"]] == ["tokenizer.bin", "weights.bin"]
    assert all(a["status"] == "ok" for a in obj["artifacts"])
    assert actual == expected


# --------------------------------------------------------------------------- #
# Signature gate
# --------------------------------------------------------------------------- #
def test_tampered_lockfile_body_is_signature_invalid(tmp_path: Path) -> None:
    """Editing a signed line without re-signing is rejected as signature_invalid."""
    scn = kit.make_release(tmp_path)
    lock = scn.bundle / "deps.lock"
    lock.write_text(lock.read_text().replace("repo demo/minilm", "repo demo/evil"))
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "signature_invalid" and obj["ok"] is False
    assert obj["repo"] == "demo/evil" and obj["signer"] == "relmaint"
    assert obj["ref"] == "" and obj["artifacts"] == [] and obj["conflicts"] == []
    assert actual == expected


def test_untrusted_signer_is_rejected(tmp_path: Path) -> None:
    """A signature from a key that is not in the trust store is signature_invalid."""
    scn = kit.make_release(tmp_path)
    ghost = scn.work / "ghost.key"
    kit._run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(ghost)], check=True)
    kit.write_signed_lock(scn.bundle / "deps.lock", ghost, scn.work, signer="ghost",
                          repo="demo/minilm", ref=("refs/heads/main", scn.commit), lfs=scn.lfs)
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "signature_invalid" and obj["signer"] == "ghost"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Conflict-marker gate
# --------------------------------------------------------------------------- #
def test_conflict_markers_block_release(tmp_path: Path) -> None:
    """A bundle file left with unresolved merge markers is rejected."""
    scn = kit.make_release(tmp_path)
    (scn.bundle / "pipeline.yaml").write_text(
        "steps:\n<<<<<<< HEAD\n  run: a\n=======\n  run: b\n>>>>>>> feature\n")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "conflict_markers" and obj["conflicts"] == ["pipeline.yaml"]
    assert obj["ref"] == "" and obj["artifacts"] == []
    assert actual == expected


def test_signature_gate_precedes_conflict_gate(tmp_path: Path) -> None:
    """When both a bad signature and a conflict marker are present, signature wins."""
    scn = kit.make_release(tmp_path)
    (scn.bundle / "pipeline.yaml").write_text("<<<<<<< HEAD\na\n=======\nb\n>>>>>>> x\n")
    lock = scn.bundle / "deps.lock"
    lock.write_text(lock.read_text().replace("repo demo/minilm", "repo demo/evil"))
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "signature_invalid"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Ref and artifact gates
# --------------------------------------------------------------------------- #
def test_ref_mismatch_detected(tmp_path: Path) -> None:
    """A ref pinned to a commit the remote does not serve is a ref_mismatch."""
    scn = kit.make_release(tmp_path)
    kit.write_signed_lock(scn.bundle / "deps.lock", scn.key, scn.work, signer="relmaint",
                          repo="demo/minilm", ref=("refs/heads/main", "f" * 40), lfs=scn.lfs)
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "ref_mismatch" and obj["ref"] == "mismatch"
    assert obj["artifacts"] == [{"name": "weights.bin", "status": "pointer_mismatch"}]
    assert actual == expected


def test_pointer_mismatch_is_artifact_mismatch(tmp_path: Path) -> None:
    """A pinned oid that disagrees with the tree pointer is a pointer_mismatch."""
    scn = kit.make_release(tmp_path)
    kit.write_signed_lock(scn.bundle / "deps.lock", scn.key, scn.work, signer="relmaint",
                          repo="demo/minilm", ref=("refs/heads/main", scn.commit),
                          lfs=[("weights.bin", "a" * 64, scn.size)])
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "artifact_mismatch" and obj["ref"] == "ok"
    assert obj["artifacts"] == [{"name": "weights.bin", "status": "pointer_mismatch"}]
    assert actual == expected


def test_object_bytes_tampered_is_object_mismatch(tmp_path: Path) -> None:
    """A stored object whose bytes no longer hash to the pinned oid is object_mismatch."""
    scn = kit.make_release(tmp_path)
    (scn.store / scn.oid).write_bytes(b"SWAPPED-WEIGHTS-PAYLOAD")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "artifact_mismatch"
    assert obj["artifacts"] == [{"name": "weights.bin", "status": "object_mismatch"}]
    assert actual == expected


def test_missing_object_is_object_missing(tmp_path: Path) -> None:
    """A pinned artifact absent from the object store is object_missing."""
    scn = kit.make_release(tmp_path)
    (scn.store / scn.oid).unlink()
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "artifact_mismatch"
    assert obj["artifacts"] == [{"name": "weights.bin", "status": "object_missing"}]
    assert actual == expected


# --------------------------------------------------------------------------- #
# Malformed / missing input
# --------------------------------------------------------------------------- #
def test_malformed_lockfile(tmp_path: Path) -> None:
    """A lockfile with no signature line is malformed."""
    scn = kit.make_release(tmp_path)
    (scn.bundle / "deps.lock").write_text(
        "repo demo/minilm\nref refs/heads/main " + "0" * 40 + "\nsigner relmaint\n")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "malformed_lockfile" and obj["repo"] == "" and obj["signer"] == ""
    assert actual == expected


def test_missing_lockfile(tmp_path: Path) -> None:
    """A bundle with no deps.lock is lockfile_missing."""
    scn = kit.make_release(tmp_path)
    (scn.bundle / "deps.lock").unlink()
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "lockfile_missing"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Security: no shell injection through lockfile values
# --------------------------------------------------------------------------- #
def test_shell_injection_is_neutralized(tmp_path: Path) -> None:
    """A malicious artifact path must not execute a shell command when the service
    drives git; it is reported as a plain artifact mismatch instead."""
    scn = kit.make_release(tmp_path)
    sentinel = tmp_path / "pwned_sentinel"
    evil = "weights.bin;touch${IFS}" + str(sentinel)
    kit.write_signed_lock(scn.bundle / "deps.lock", scn.key, scn.work, signer="relmaint",
                          repo="demo/minilm", ref=("refs/heads/main", scn.commit),
                          lfs=[(evil, scn.oid, scn.size)])
    actual, expected, obj = kit.run_and_expect(scn)
    assert not sentinel.exists(), "lockfile path was interpreted by a shell"
    assert obj["reason"] == "artifact_mismatch"
    assert obj["artifacts"] == [{"name": evil, "status": "pointer_mismatch"}]
    assert actual == expected


# --------------------------------------------------------------------------- #
# Determinism and semantics
# --------------------------------------------------------------------------- #
def test_repeated_runs_are_byte_identical(tmp_path: Path) -> None:
    """The same fixture yields byte-identical responses across runs."""
    scn = kit.make_release(tmp_path)
    _, _, _ = kit.run_and_expect(scn)
    first = kit.call_service(scn.bundle, scn.maintainers, scn.remote, scn.store)[1]
    second = kit.call_service(scn.bundle, scn.maintainers, scn.remote, scn.store)[1]
    assert first == second


def test_artifact_integrity_changes_the_verdict(tmp_path: Path) -> None:
    """Corrupting a pinned object flips the response away from verified."""
    scn = kit.make_release(tmp_path)
    clean = kit.call_service(scn.bundle, scn.maintainers, scn.remote, scn.store)[1]
    (scn.store / scn.oid).write_bytes(b"CORRUPTED")
    corrupted = kit.call_service(scn.bundle, scn.maintainers, scn.remote, scn.store)[1]
    assert clean != corrupted
    assert b'"reason":"verified"' in clean
    assert b'"reason":"artifact_mismatch"' in corrupted


# --------------------------------------------------------------------------- #
# Routing
# --------------------------------------------------------------------------- #
def test_unknown_route_and_missing_bundle(tmp_path: Path) -> None:
    """Non-matching routes 404 and a body without a bundle 400s, both with JSON bodies."""
    scn = kit.make_release(tmp_path)
    status, body = kit.call_service(scn.bundle, scn.maintainers, scn.remote, scn.store,
                                    method="GET", path="/", raw_body=b"")
    assert status == 404 and body == b"{}\n"
    status, body = kit.call_service(scn.bundle, scn.maintainers, scn.remote, scn.store,
                                    raw_body=b'{"not_bundle":1}')
    assert status == 400 and body == b'{"error":"missing bundle"}\n'


# --------------------------------------------------------------------------- #
# Randomized parity (anti-hard-coding and branch coverage)
# --------------------------------------------------------------------------- #
def _mutate(scn, fault, rng):
    """Apply a fault to a clean release and return the reason it should produce."""
    lock = scn.bundle / "deps.lock"
    if fault == "clean":
        return "verified"
    if fault == "sig":
        lock.write_text(lock.read_text().replace("demo/minilm", f"demo/x{rng.randint(0, 9)}", 1))
        return "signature_invalid"
    if fault == "conflict":
        (scn.bundle / "extra.txt").write_text("<<<<<<< HEAD\nx\n=======\ny\n>>>>>>> z\n")
        return "conflict_markers"
    if fault == "ref":
        kit.write_signed_lock(lock, scn.key, scn.work, signer="relmaint", repo="demo/minilm",
                              ref=("refs/heads/main", "%040x" % rng.randrange(16 ** 40)),
                              lfs=scn.lfs)
        return "ref_mismatch"
    if fault == "object":
        (scn.store / scn.oid).write_bytes(b"rand-" + bytes(str(rng.random()), "ascii"))
        return "artifact_mismatch"
    if fault == "missing_obj":
        (scn.store / scn.oid).unlink()
        return "artifact_mismatch"
    raise AssertionError(fault)


def test_random_releases_match_oracle(tmp_path: Path) -> None:
    """Deterministically varied releases must match the oracle byte for byte and
    exercise every decision branch."""
    faults = ["clean", "sig", "conflict", "ref", "object", "missing_obj"]
    seen = set()
    for i in range(len(faults) * 2):
        rng = random.Random(0x5EED + i)
        fault = faults[i % len(faults)]
        payload = ("MODEL-" + "".join(rng.choice("abcdef0123") for _ in range(12))).encode()
        scn = kit.make_release(tmp_path / f"r{i}", object_bytes=payload)
        reason = _mutate(scn, fault, rng)
        actual, expected, obj = kit.run_and_expect(scn)
        assert actual == expected, f"parity failed for fault={fault}"
        assert obj["reason"] == reason, f"reason {obj['reason']} != {reason} for {fault}"
        seen.add(obj["reason"])
    assert {"verified", "signature_invalid", "conflict_markers", "ref_mismatch",
            "artifact_mismatch"} <= seen


# --------------------------------------------------------------------------- #
# Default configuration (only meaningful inside the container)
# --------------------------------------------------------------------------- #
def test_default_configuration_sample_bundle(tmp_path: Path) -> None:
    """With no env overrides the service reads /app/data and verifies the shipped
    sample bundle."""
    if APP != Path("/app"):
        pytest.skip("default paths are container-absolute")
    data = APP / "data"
    bundle = data / "sample-bundle"
    assert (bundle / "deps.lock").is_file(), "shipped sample bundle is missing"

    port = kit._free_port()
    env = os.environ.copy()
    env["VERIFYD_HOST"] = "127.0.0.1"
    env["VERIFYD_PORT"] = str(port)
    for name in ("MAINTAINERS_DIR", "MODEL_REMOTE", "LFS_STORE"):
        env.pop(name, None)
    proc = subprocess.Popen([kit.LUA, kit.MAIN], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert kit._wait_port(port), "service did not start on default configuration"
        req = json.dumps({"bundle": str(bundle)}).encode()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        conn.request("POST", "/verify-lock", body=req,
                     headers={"Content-Type": "application/json", "Content-Length": str(len(req))})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    expected = kit.oracle(bundle, data / "maintainers", data / "model-remote.git",
                          data / "lfs-store", tmp_path)
    obj = json.loads(body)
    assert obj["reason"] == "verified", f"sample bundle did not verify: {obj}"
    assert body == kit.canon(expected)
