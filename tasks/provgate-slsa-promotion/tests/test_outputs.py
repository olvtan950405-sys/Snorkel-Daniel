"""Black-box verifier for the provgate release-promotion gate.

Every case mints a fresh release key, artifact files, a builder allowlist, a
production state, and a signed provenance, runs the compiled Go tool, and compares
its stdout to an independent Python reimplementation of the contract (see provkit).
Keys, digests, and versions differ every run, so hard-coded output cannot pass.
"""

from __future__ import annotations

import json
import os
import random
import subprocess
from pathlib import Path

import pytest

import provkit as kit

APP = Path(os.environ.get("APP_DIR", "/app"))


# --------------------------------------------------------------------------- #
# Happy path / shape
# --------------------------------------------------------------------------- #
def test_clean_release_verifies(tmp_path: Path) -> None:
    """A signed bundle from a trusted builder, newer, above the floor, and byte-intact
    verifies."""
    scn = kit.make_bundle(tmp_path)
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["ok"] is True and obj["reason"] == "verified"
    assert obj["artifacts"] == [{"name": "app.tar", "status": "ok"}]
    assert obj["promoted"] == "1.5.0" and obj["version"] == "2.0.0"
    assert obj["builder"] == kit.DEFAULT_BUILDER
    assert actual == expected


def test_response_is_canonical_json(tmp_path: Path) -> None:
    """stdout is canonical JSON: sorted keys, compact separators, one trailing newline."""
    scn = kit.make_bundle(tmp_path)
    actual, expected, _ = kit.run_and_expect(scn)
    assert actual.endswith(b"\n") and not actual.endswith(b"\n\n")
    assert b", " not in actual and b": " not in actual
    assert kit.canon(json.loads(actual)) == actual
    assert actual == expected


def test_multiple_artifacts_sorted(tmp_path: Path) -> None:
    """Every artifact is reported, sorted by name."""
    scn = kit.make_bundle(tmp_path, artifacts=[("app.tar", b"APP"), ("agent.tar", b"AGENT-BYTES")])
    actual, expected, obj = kit.run_and_expect(scn)
    assert [c["name"] for c in obj["artifacts"]] == ["agent.tar", "app.tar"]
    assert actual == expected


# --------------------------------------------------------------------------- #
# Provenance presence / parsing
# --------------------------------------------------------------------------- #
def test_provenance_missing(tmp_path: Path) -> None:
    """A bundle with no provenance is provenance_missing but still reports promoted."""
    scn = kit.make_bundle(tmp_path)
    (scn.bundle / "provenance").unlink()
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "provenance_missing" and obj["promoted"] == "1.5.0"
    assert obj["artifacts"] == [] and obj["version"] == "" and obj["builder"] == ""
    assert actual == expected


def test_malformed_provenance(tmp_path: Path) -> None:
    """A provenance with no signature line is malformed."""
    scn = kit.make_bundle(tmp_path)
    (scn.bundle / "provenance").write_text(
        "builder x\nsource_version 2.0.0\nmin_promoted 1.0.0\nsigner relkey\n")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "malformed_provenance"
    assert obj["signer"] == "" and obj["version"] == "" and obj["builder"] == ""
    assert actual == expected


def test_bad_version_is_malformed(tmp_path: Path) -> None:
    """A non MAJOR.MINOR.PATCH source_version makes the provenance malformed."""
    scn = kit.make_bundle(tmp_path)
    kit.write_signed_provenance(scn.bundle / "provenance", scn.key, scn.work, signer="relkey",
                                builder=scn.builder, version="2.0", min_promoted="1.0.0",
                                artifacts=scn.prov_arts)
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "malformed_provenance"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Signature gate
# --------------------------------------------------------------------------- #
def test_tampered_provenance_is_signature_invalid(tmp_path: Path) -> None:
    """Editing a signed line without re-signing is rejected as signature_invalid."""
    scn = kit.make_bundle(tmp_path)
    prov = scn.bundle / "provenance"
    prov.write_text(prov.read_text().replace("min_promoted 1.0.0", "min_promoted 0.0.0"))
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "signature_invalid" and obj["signer"] == "relkey"
    assert obj["version"] == "2.0.0" and obj["artifacts"] == []
    assert actual == expected


def test_untrusted_signer_is_rejected(tmp_path: Path) -> None:
    """A signature from a key absent from the trust store is signature_invalid."""
    scn = kit.make_bundle(tmp_path)
    ghost = scn.work / "ghost.key"
    kit._run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(ghost)], check=True)
    kit.write_signed_provenance(scn.bundle / "provenance", ghost, scn.work, signer="ghost",
                                builder=scn.builder, version="2.0.0", min_promoted="1.0.0",
                                artifacts=scn.prov_arts)
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "signature_invalid" and obj["signer"] == "ghost"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Builder allowlist gate
# --------------------------------------------------------------------------- #
def test_untrusted_builder_is_rejected(tmp_path: Path) -> None:
    """A validly-signed provenance from a builder outside the allowlist is rejected —
    the signature is good but the builder is not permitted to ship."""
    scn = kit.make_bundle(tmp_path, builder="https://evil.example/rogue-builder")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "untrusted_builder"
    assert obj["builder"] == "https://evil.example/rogue-builder"
    assert obj["signer"] == "relkey" and obj["artifacts"] == []
    assert actual == expected


def test_signature_precedes_builder_gate(tmp_path: Path) -> None:
    """An untrusted builder whose signature is also invalid fails on the signature
    gate first (gate ordering)."""
    scn = kit.make_bundle(tmp_path, builder="https://evil.example/rogue-builder")
    prov = scn.bundle / "provenance"
    prov.write_text(prov.read_text().replace("min_promoted 1.0.0", "min_promoted 0.0.0"))
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "signature_invalid"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Conflict-marker gate
# --------------------------------------------------------------------------- #
def test_conflict_markers_block(tmp_path: Path) -> None:
    """An unresolved merge marker anywhere in the bundle is rejected."""
    scn = kit.make_bundle(tmp_path)
    (scn.bundle / "notes.txt").write_text("changelog\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> x\n")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "conflict_markers" and obj["artifacts"] == []
    assert actual == expected


# --------------------------------------------------------------------------- #
# Artifact gate
# --------------------------------------------------------------------------- #
def test_artifact_size_mismatch(tmp_path: Path) -> None:
    """An artifact whose bytes changed length is a size_mismatch."""
    scn = kit.make_bundle(tmp_path)
    (scn.bundle / "app.tar").write_bytes(scn.artifacts[0].data + b"-EXTRA")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "artifact_mismatch"
    assert obj["artifacts"] == [{"name": "app.tar", "status": "size_mismatch"}]
    assert actual == expected


def test_artifact_sha_mismatch(tmp_path: Path) -> None:
    """A same-size but altered artifact is a sha_mismatch."""
    scn = kit.make_bundle(tmp_path)
    original = scn.artifacts[0].data
    (scn.bundle / "app.tar").write_bytes(b"Z" * len(original))
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["artifacts"] == [{"name": "app.tar", "status": "sha_mismatch"}]
    assert actual == expected


def test_artifact_missing(tmp_path: Path) -> None:
    """A pinned artifact absent from the bundle is missing."""
    scn = kit.make_bundle(tmp_path)
    (scn.bundle / "app.tar").unlink()
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["artifacts"] == [{"name": "app.tar", "status": "missing"}]
    assert actual == expected


# --------------------------------------------------------------------------- #
# Version policy (numeric, rollback-protected)
# --------------------------------------------------------------------------- #
def test_rollback_is_rejected(tmp_path: Path) -> None:
    """A build not strictly newer than what is in production is rejected, even when a
    lexical comparison would allow it (promoted 10.0.0, build 9.0.0)."""
    scn = kit.make_bundle(tmp_path, version="9.0.0", min_promoted="1.0.0", promoted="10.0.0")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "version_rejected" and obj["promoted"] == "10.0.0"
    assert actual == expected


def test_numeric_ordering_allows_ten_over_nine(tmp_path: Path) -> None:
    """10.0.0 is newer than 9.0.0 numerically; a lexical compare would wrongly reject."""
    scn = kit.make_bundle(tmp_path, version="10.0.0", min_promoted="1.0.0", promoted="9.0.0")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "verified"
    assert actual == expected


def test_equal_version_rejected(tmp_path: Path) -> None:
    """Re-promoting the same version is not a forward step."""
    scn = kit.make_bundle(tmp_path, version="2.0.0", min_promoted="1.0.0", promoted="2.0.0")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "version_rejected"
    assert actual == expected


def test_floor_unmet_rejected(tmp_path: Path) -> None:
    """Production below the release's min_promoted floor cannot take it directly."""
    scn = kit.make_bundle(tmp_path, version="5.0.0", min_promoted="4.0.0", promoted="1.0.0")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "version_rejected"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Security: no shell injection via an artifact path
# --------------------------------------------------------------------------- #
def test_shell_injection_is_neutralized(tmp_path: Path) -> None:
    """A malicious artifact path must not execute a shell command when the tool hashes
    it; it is reported as a plain artifact mismatch instead."""
    scn = kit.make_bundle(tmp_path)
    sentinel = tmp_path / "pwned_sentinel"
    evil = "app.tar;touch${IFS}" + str(sentinel)
    art = scn.artifacts[0]
    kit.write_signed_provenance(scn.bundle / "provenance", scn.key, scn.work, signer="relkey",
                                builder=scn.builder, version="2.0.0", min_promoted="1.0.0",
                                artifacts=[("app", evil, art.oid, art.size)])
    actual, expected, obj = kit.run_and_expect(scn)
    assert not sentinel.exists(), "artifact path was interpreted by a shell"
    assert obj["reason"] == "artifact_mismatch"
    assert obj["artifacts"] == [{"name": "app", "status": "missing"}]
    assert actual == expected


# --------------------------------------------------------------------------- #
# Determinism / semantics
# --------------------------------------------------------------------------- #
def test_repeated_runs_byte_identical(tmp_path: Path) -> None:
    """The same fixture produces identical output across runs."""
    scn = kit.make_bundle(tmp_path)
    first = kit.call_tool(scn.bundle, scn.keystore, scn.allowed_builders, scn.promoted_state)
    second = kit.call_tool(scn.bundle, scn.keystore, scn.allowed_builders, scn.promoted_state)
    assert first == second


def test_corrupting_artifact_changes_verdict(tmp_path: Path) -> None:
    """Corrupting an artifact flips the verdict away from verified."""
    scn = kit.make_bundle(tmp_path)
    clean = kit.call_tool(scn.bundle, scn.keystore, scn.allowed_builders, scn.promoted_state)
    (scn.bundle / "app.tar").write_bytes(b"CORRUPT")
    dirty = kit.call_tool(scn.bundle, scn.keystore, scn.allowed_builders, scn.promoted_state)
    assert clean != dirty
    assert b'"reason":"verified"' in clean
    assert b'"reason":"artifact_mismatch"' in dirty


# --------------------------------------------------------------------------- #
# Randomized parity + branch coverage
# --------------------------------------------------------------------------- #
def _mutate(scn, fault, rng):
    prov = scn.bundle / "provenance"
    if fault == "clean":
        return "verified"
    if fault == "sig":
        prov.write_text(prov.read_text().replace(
            "min_promoted 1.0.0", f"min_promoted 0.{rng.randint(1, 9)}.0"))
        return "signature_invalid"
    if fault == "builder":
        kit.write_signed_provenance(prov, scn.key, scn.work, signer="relkey",
                                    builder=f"https://evil.example/b{rng.randint(1, 9)}",
                                    version="2.0.0", min_promoted="1.0.0",
                                    artifacts=scn.prov_arts)
        return "untrusted_builder"
    if fault == "conflict":
        (scn.bundle / "x.txt").write_text("<<<<<<< HEAD\na\n=======\nb\n>>>>>>> y\n")
        return "conflict_markers"
    if fault == "artifact":
        (scn.bundle / "app.tar").write_bytes(b"mutated-" + bytes(str(rng.random()), "ascii"))
        return "artifact_mismatch"
    if fault == "rollback":
        kit.write_signed_provenance(prov, scn.key, scn.work, signer="relkey", builder=scn.builder,
                                    version="1.0.0", min_promoted="1.0.0", artifacts=scn.prov_arts)
        return "version_rejected"
    raise AssertionError(fault)


def test_random_bundles_match_oracle(tmp_path: Path) -> None:
    """Varied bundles must match the oracle byte for byte and hit every branch."""
    faults = ["clean", "sig", "builder", "conflict", "artifact", "rollback"]
    seen = set()
    for i in range(len(faults) * 2):
        rng = random.Random(0xF00D + i)
        fault = faults[i % len(faults)]
        payload = ("ART-" + "".join(rng.choice("0123456789abcdef") for _ in range(10))).encode()
        scn = kit.make_bundle(tmp_path / f"b{i}", artifacts=[("app.tar", payload)])
        reason = _mutate(scn, fault, rng)
        actual, expected, obj = kit.run_and_expect(scn)
        assert actual == expected, f"parity failed for fault={fault}"
        assert obj["reason"] == reason
        seen.add(obj["reason"])
    assert {"verified", "signature_invalid", "untrusted_builder", "conflict_markers",
            "artifact_mismatch", "version_rejected"} <= seen


# --------------------------------------------------------------------------- #
# Default configuration (container only)
# --------------------------------------------------------------------------- #
def test_default_configuration_sample_bundle(tmp_path: Path) -> None:
    """With no env overrides the tool reads /app/data and verifies the shipped sample."""
    if APP != Path("/app"):
        pytest.skip("default paths are container-absolute")
    data = APP / "data"
    bundle = data / "sample-bundle"
    assert (bundle / "provenance").is_file(), "shipped sample bundle is missing"

    env = os.environ.copy()
    for name in ("KEYSTORE_DIR", "ALLOWED_BUILDERS", "PROMOTED_STATE"):
        env.pop(name, None)
    result = subprocess.run([kit.TOOL, str(bundle)], capture_output=True, env=env, timeout=30)
    assert result.returncode == 0, result.stderr.decode(errors="replace")

    expected = kit.oracle(bundle, data / "keystore", data / "allowed-builders",
                          data / "promoted-state", tmp_path)
    obj = json.loads(result.stdout)
    assert obj["reason"] == "verified", f"sample did not verify: {obj}"
    assert result.stdout == kit.canon(expected)
