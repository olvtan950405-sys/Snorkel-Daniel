"""Black-box verifier for the fwverify firmware-update gate.

Every case mints a fresh release key, component images, a device state, and a
signed manifest, runs the compiled C tool, and compares its stdout to an
independent Python reimplementation of the contract (see fwkit). Keys, digests,
and versions differ every run, so hard-coded output cannot pass.
"""

from __future__ import annotations

import json
import os
import random
import subprocess
from pathlib import Path

import pytest

import fwkit as kit

APP = Path(os.environ.get("APP_DIR", "/app"))


# --------------------------------------------------------------------------- #
# Happy path / shape
# --------------------------------------------------------------------------- #
def test_clean_update_verifies(tmp_path: Path) -> None:
    """A signed bundle that is newer, above the floor, and byte-intact verifies."""
    scn = kit.make_bundle(tmp_path)
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["ok"] is True and obj["reason"] == "verified"
    assert obj["components"] == [{"name": "boot.img", "status": "ok"}]
    assert obj["installed"] == "1.5.0" and obj["version"] == "2.0.0"
    assert actual == expected


def test_response_is_canonical_json(tmp_path: Path) -> None:
    """stdout is canonical JSON: sorted keys, compact separators, one trailing newline."""
    scn = kit.make_bundle(tmp_path)
    actual, expected, _ = kit.run_and_expect(scn)
    assert actual.endswith(b"\n") and not actual.endswith(b"\n\n")
    assert b", " not in actual and b": " not in actual
    assert kit.canon(json.loads(actual)) == actual
    assert actual == expected


def test_multiple_components_sorted(tmp_path: Path) -> None:
    """Every component is reported, sorted by name."""
    scn = kit.make_bundle(tmp_path, components=[("boot.img", b"BOOT"), ("app.img", b"APP-BYTES")])
    actual, expected, obj = kit.run_and_expect(scn)
    assert [c["name"] for c in obj["components"]] == ["app.img", "boot.img"]
    assert actual == expected


# --------------------------------------------------------------------------- #
# Manifest presence / parsing
# --------------------------------------------------------------------------- #
def test_manifest_missing(tmp_path: Path) -> None:
    """A bundle with no manifest is manifest_missing but still reports installed."""
    scn = kit.make_bundle(tmp_path)
    (scn.bundle / "manifest").unlink()
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "manifest_missing" and obj["installed"] == "1.5.0"
    assert obj["components"] == [] and obj["version"] == ""
    assert actual == expected


def test_malformed_manifest(tmp_path: Path) -> None:
    """A manifest with no signature line is malformed."""
    scn = kit.make_bundle(tmp_path)
    (scn.bundle / "manifest").write_text("version 2.0.0\nmin_from 1.0.0\nsigner relkey\n")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "malformed_manifest" and obj["signer"] == "" and obj["version"] == ""
    assert actual == expected


def test_bad_version_is_malformed(tmp_path: Path) -> None:
    """A non MAJOR.MINOR.PATCH version makes the manifest malformed."""
    scn = kit.make_bundle(tmp_path)
    kit.write_signed_manifest(scn.bundle / "manifest", scn.key, scn.work, signer="relkey",
                              version="2.0", min_from="1.0.0", components=scn.manifest_comps)
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "malformed_manifest"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Signature gate
# --------------------------------------------------------------------------- #
def test_tampered_manifest_is_signature_invalid(tmp_path: Path) -> None:
    """Editing a signed line without re-signing is rejected as signature_invalid."""
    scn = kit.make_bundle(tmp_path)
    man = scn.bundle / "manifest"
    man.write_text(man.read_text().replace("min_from 1.0.0", "min_from 0.0.0"))
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "signature_invalid" and obj["signer"] == "relkey"
    assert obj["version"] == "2.0.0" and obj["components"] == []
    assert actual == expected


def test_untrusted_signer_is_rejected(tmp_path: Path) -> None:
    """A signature from a key absent from the trust store is signature_invalid."""
    scn = kit.make_bundle(tmp_path)
    ghost = scn.work / "ghost.key"
    kit._run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", str(ghost)], check=True)
    kit.write_signed_manifest(scn.bundle / "manifest", ghost, scn.work, signer="ghost",
                              version="2.0.0", min_from="1.0.0", components=scn.manifest_comps)
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "signature_invalid" and obj["signer"] == "ghost"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Conflict-marker gate
# --------------------------------------------------------------------------- #
def test_conflict_markers_block(tmp_path: Path) -> None:
    """An unresolved merge marker anywhere in the bundle is rejected."""
    scn = kit.make_bundle(tmp_path)
    (scn.bundle / "notes.txt").write_text("changelog\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> x\n")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "conflict_markers" and obj["components"] == []
    assert actual == expected


# --------------------------------------------------------------------------- #
# Component gate
# --------------------------------------------------------------------------- #
def test_component_size_mismatch(tmp_path: Path) -> None:
    """A component whose bytes changed length is a size_mismatch."""
    scn = kit.make_bundle(tmp_path)
    (scn.bundle / "boot.img").write_bytes(scn.components[0].data + b"-EXTRA")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "component_mismatch"
    assert obj["components"] == [{"name": "boot.img", "status": "size_mismatch"}]
    assert actual == expected


def test_component_sha_mismatch(tmp_path: Path) -> None:
    """A same-size but altered component is a sha_mismatch."""
    scn = kit.make_bundle(tmp_path)
    original = scn.components[0].data
    (scn.bundle / "boot.img").write_bytes(b"Z" * len(original))
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["components"] == [{"name": "boot.img", "status": "sha_mismatch"}]
    assert actual == expected


def test_component_missing(tmp_path: Path) -> None:
    """A pinned component absent from the bundle is missing."""
    scn = kit.make_bundle(tmp_path)
    (scn.bundle / "boot.img").unlink()
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["components"] == [{"name": "boot.img", "status": "missing"}]
    assert actual == expected


# --------------------------------------------------------------------------- #
# Version policy (numeric, rollback-protected)
# --------------------------------------------------------------------------- #
def test_rollback_is_rejected(tmp_path: Path) -> None:
    """An update not strictly newer than the installed version is rejected, even when
    a lexical comparison would allow it (installed 10.0.0, bundle 9.0.0)."""
    scn = kit.make_bundle(tmp_path, version="9.0.0", min_from="1.0.0", installed="10.0.0")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "version_rejected" and obj["installed"] == "10.0.0"
    assert actual == expected


def test_numeric_ordering_allows_ten_over_nine(tmp_path: Path) -> None:
    """10.0.0 is newer than 9.0.0 numerically; a lexical compare would wrongly reject."""
    scn = kit.make_bundle(tmp_path, version="10.0.0", min_from="1.0.0", installed="9.0.0")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "verified"
    assert actual == expected


def test_equal_version_rejected(tmp_path: Path) -> None:
    """Re-installing the same version is not a forward step."""
    scn = kit.make_bundle(tmp_path, version="2.0.0", min_from="1.0.0", installed="2.0.0")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "version_rejected"
    assert actual == expected


def test_floor_unmet_rejected(tmp_path: Path) -> None:
    """A device below the update's min_from cannot take it directly."""
    scn = kit.make_bundle(tmp_path, version="5.0.0", min_from="4.0.0", installed="1.0.0")
    actual, expected, obj = kit.run_and_expect(scn)
    assert obj["reason"] == "version_rejected"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Security: no shell injection via a component path
# --------------------------------------------------------------------------- #
def test_shell_injection_is_neutralized(tmp_path: Path) -> None:
    """A malicious component file name must not execute a shell command when the tool
    hashes it; it is reported as a plain component mismatch instead."""
    scn = kit.make_bundle(tmp_path)
    sentinel = tmp_path / "pwned_sentinel"
    evil = "boot.img;touch${IFS}" + str(sentinel)
    comp = scn.components[0]
    kit.write_signed_manifest(scn.bundle / "manifest", scn.key, scn.work, signer="relkey",
                              version="2.0.0", min_from="1.0.0",
                              components=[("boot", evil, comp.oid, comp.size)])
    actual, expected, obj = kit.run_and_expect(scn)
    assert not sentinel.exists(), "component file name was interpreted by a shell"
    assert obj["reason"] == "component_mismatch"
    assert obj["components"] == [{"name": "boot", "status": "missing"}]
    assert actual == expected


# --------------------------------------------------------------------------- #
# Determinism / semantics
# --------------------------------------------------------------------------- #
def test_repeated_runs_byte_identical(tmp_path: Path) -> None:
    """The same fixture produces identical output across runs."""
    scn = kit.make_bundle(tmp_path)
    first = kit.call_tool(scn.bundle, scn.maintainers, scn.device_state)
    second = kit.call_tool(scn.bundle, scn.maintainers, scn.device_state)
    assert first == second


def test_corrupting_component_changes_verdict(tmp_path: Path) -> None:
    """Corrupting a component flips the verdict away from verified."""
    scn = kit.make_bundle(tmp_path)
    clean = kit.call_tool(scn.bundle, scn.maintainers, scn.device_state)
    (scn.bundle / "boot.img").write_bytes(b"CORRUPT")
    dirty = kit.call_tool(scn.bundle, scn.maintainers, scn.device_state)
    assert clean != dirty
    assert b'"reason":"verified"' in clean
    assert b'"reason":"component_mismatch"' in dirty


# --------------------------------------------------------------------------- #
# Randomized parity + branch coverage
# --------------------------------------------------------------------------- #
def _mutate(scn, fault, rng):
    man = scn.bundle / "manifest"
    if fault == "clean":
        return "verified"
    if fault == "sig":
        man.write_text(man.read_text().replace("min_from 1.0.0", f"min_from 0.{rng.randint(1, 9)}.0"))
        return "signature_invalid"
    if fault == "conflict":
        (scn.bundle / "x.txt").write_text("<<<<<<< HEAD\na\n=======\nb\n>>>>>>> y\n")
        return "conflict_markers"
    if fault == "component":
        (scn.bundle / "boot.img").write_bytes(b"mutated-" + bytes(str(rng.random()), "ascii"))
        return "component_mismatch"
    if fault == "rollback":
        kit.write_signed_manifest(man, scn.key, scn.work, signer="relkey", version="1.0.0",
                                  min_from="1.0.0", components=scn.manifest_comps)
        return "version_rejected"
    raise AssertionError(fault)


def test_random_bundles_match_oracle(tmp_path: Path) -> None:
    """Varied bundles must match the oracle byte for byte and hit every branch."""
    faults = ["clean", "sig", "conflict", "component", "rollback"]
    seen = set()
    for i in range(len(faults) * 2):
        rng = random.Random(0xF00D + i)
        fault = faults[i % len(faults)]
        payload = ("IMG-" + "".join(rng.choice("0123456789abcdef") for _ in range(10))).encode()
        scn = kit.make_bundle(tmp_path / f"b{i}", components=[("boot.img", payload)])
        reason = _mutate(scn, fault, rng)
        actual, expected, obj = kit.run_and_expect(scn)
        assert actual == expected, f"parity failed for fault={fault}"
        assert obj["reason"] == reason
        seen.add(obj["reason"])
    assert {"verified", "signature_invalid", "conflict_markers",
            "component_mismatch", "version_rejected"} <= seen


# --------------------------------------------------------------------------- #
# Default configuration (container only)
# --------------------------------------------------------------------------- #
def test_default_configuration_sample_bundle(tmp_path: Path) -> None:
    """With no env overrides the tool reads /app/data and verifies the shipped sample."""
    if APP != Path("/app"):
        pytest.skip("default paths are container-absolute")
    data = APP / "data"
    bundle = data / "sample-bundle"
    assert (bundle / "manifest").is_file(), "shipped sample bundle is missing"

    env = os.environ.copy()
    for name in ("MAINTAINERS_DIR", "DEVICE_STATE"):
        env.pop(name, None)
    result = subprocess.run([kit.TOOL, str(bundle)], capture_output=True, env=env, timeout=30)
    assert result.returncode == 0, result.stderr.decode(errors="replace")

    expected = kit.oracle(bundle, data / "maintainers", data / "device-state", tmp_path)
    obj = json.loads(result.stdout)
    assert obj["reason"] == "verified", f"sample did not verify: {obj}"
    assert result.stdout == kit.canon(expected)
