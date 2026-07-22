"""Black-box verifier for the jwtaudit issuance auditor.

Every case mints fresh RSA/HMAC keys, tokens, a sealed lease store, and a lease key,
runs the compiled Go tool, and compares its stdout to an independent Python
reimplementation of the contract (see jwtkit). Keys and signatures differ every run,
so hard-coded output cannot pass.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

import jwtkit as kit

APP = Path(os.environ.get("APP_DIR", "/app"))
NOW = 1_000_000
EXP = NOW + 3600


def base_snapshot(tmp_path: Path) -> kit.Snapshot:
    """One RSA key, one HMAC key, two active tokens each backed by a valid lease."""
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-a")
    s.add_hmac_key("hmac-a")
    s.add_token("t-rsa.jwt", kid="rsa-a", sub="svc-billing", jti="j-rsa", exp=EXP)
    s.add_token("t-hmac.jwt", kid="hmac-a", sub="svc-metrics", jti="j-hmac", exp=EXP)
    s.add_lease("j-rsa", "svc-billing", EXP)
    s.add_lease("j-hmac", "svc-metrics", EXP)
    return s.commit()


# --------------------------------------------------------------------------- #
# Happy path / shape
# --------------------------------------------------------------------------- #
def test_clean_snapshot_all_active(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["ok"] is True
    assert obj["orphan_leases"] == []
    assert {t["id"]: t["status"] for t in obj["tokens"]} == {
        "t-rsa.jwt": "active", "t-hmac.jwt": "active"}
    assert obj["summary"] == {"active": 2}
    assert actual == expected


def test_response_is_canonical_json(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    actual, expected, _ = kit.run_and_expect(s, now=NOW)
    assert actual.endswith(b"\n") and not actual.endswith(b"\n\n")
    assert b", " not in actual and b": " not in actual
    assert kit.canon(json.loads(actual)) == actual
    assert actual == expected


def test_tokens_and_now_are_typed(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["now"] == NOW and isinstance(obj["now"], int)
    assert b'"now":1000000' in actual
    assert [t["id"] for t in obj["tokens"]] == ["t-hmac.jwt", "t-rsa.jwt"]  # sorted by id
    assert actual == expected


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #
def test_malformed_token(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    (s.tokens / "t-rsa.jwt").write_text("not.a valid!token\n")
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    bad = next(t for t in obj["tokens"] if t["id"] == "t-rsa.jwt")
    assert bad["status"] == "malformed"
    assert bad["jti"] == "" and bad["kid"] == "" and bad["subject"] == ""
    assert actual == expected


def test_non_jwt_files_ignored(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    (s.tokens / "README.txt").write_text("ignore me\n")
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert {t["id"] for t in obj["tokens"]} == {"t-rsa.jwt", "t-hmac.jwt"}
    assert actual == expected


# --------------------------------------------------------------------------- #
# Key set gates
# --------------------------------------------------------------------------- #
def test_unknown_kid(tmp_path: Path) -> None:
    """A token whose header names a kid absent from the JWKS is unknown_kid — even
    when it carries a real signature from a key that IS in the store."""
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-a")
    hdr = kit.seg({"alg": "RS256", "kid": "rsa-does-not-exist"})
    pay = kit.seg({"iss": kit.ISSUER, "sub": "svc", "jti": "j2", "exp": EXP})
    sig = kit.b64url(s.sign_rs256("rsa-a", (hdr + "." + pay).encode()))
    s.add_token("ghost.jwt", kid="rsa-a", sub="svc", jti="j2", exp=EXP,
                raw=hdr + "." + pay + "." + sig)
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    g = obj["tokens"][0]
    assert g["status"] == "unknown_kid" and g["kid"] == "rsa-does-not-exist"
    assert actual == expected


def test_retired_key_is_rejected_even_if_signed(tmp_path: Path) -> None:
    """A validly signed token from a rotated-out key is key_retired, not active."""
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-old", status="retired")
    s.add_token("t.jwt", kid="rsa-old", sub="svc", jti="j1", exp=EXP)
    s.add_lease("j1", "svc", EXP)
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["tokens"][0]["status"] == "key_retired"
    assert obj["orphan_leases"] == ["j1"]  # the lease outlived its retired key
    assert actual == expected


def test_retired_precedes_signature(tmp_path: Path) -> None:
    """A retired key with a bad signature still reports key_retired (gate order)."""
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-old", status="retired")
    s.add_token("t.jwt", kid="rsa-old", sub="svc", jti="j1", exp=EXP, sign="garbage")
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["tokens"][0]["status"] == "key_retired"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Signature gate + algorithm binding (security)
# --------------------------------------------------------------------------- #
def test_tampered_payload_is_bad_signature(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    tok = (s.tokens / "t-rsa.jwt").read_text().strip()
    h, p, sig = tok.split(".")
    forged_p = kit.seg({"iss": kit.ISSUER, "sub": "attacker", "jti": "j-rsa", "exp": EXP})
    (s.tokens / "t-rsa.jwt").write_text(f"{h}.{forged_p}.{sig}\n")
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert next(t for t in obj["tokens"] if t["id"] == "t-rsa.jwt")["status"] == "bad_signature"
    assert actual == expected


def test_algorithm_confusion_is_rejected(tmp_path: Path) -> None:
    """A token claiming HS256 but naming an RSA key, HMAC-signed with the public
    modulus, must NOT verify: the algorithm is bound to the key, not the header."""
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-a")
    s.add_token("attack.jwt", kid="rsa-a", sub="attacker", jti="j-evil", exp=EXP,
                sign="confuse")
    s.add_token("ok.jwt", kid="rsa-a", sub="svc", jti="j-ok", exp=EXP)
    s.add_lease("j-ok", "svc", EXP)
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    attack = next(t for t in obj["tokens"] if t["id"] == "attack.jwt")
    good = next(t for t in obj["tokens"] if t["id"] == "ok.jwt")
    assert attack["status"] == "bad_signature", "algorithm-confusion token was accepted"
    assert good["status"] == "active"
    assert obj["ok"] is False
    assert actual == expected


def test_alg_none_is_rejected(tmp_path: Path) -> None:
    """An alg=none token against an RSA key must be bad_signature, never accepted."""
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-a")
    s.add_token("none.jwt", kid="rsa-a", sub="attacker", jti="j-none", exp=EXP, sign="none")
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["tokens"][0]["status"] == "bad_signature"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Claim gates
# --------------------------------------------------------------------------- #
def test_wrong_issuer(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-a")
    s.add_token("t.jwt", kid="rsa-a", sub="svc", jti="j1", exp=EXP,
                iss="https://evil.example/issuer")
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["tokens"][0]["status"] == "wrong_issuer"
    assert actual == expected


def test_expired_at_boundary(tmp_path: Path) -> None:
    """exp equal to now is expired (valid only strictly before exp)."""
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-a")
    s.add_token("t.jwt", kid="rsa-a", sub="svc", jti="j1", exp=NOW)
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["tokens"][0]["status"] == "expired"
    assert actual == expected


def test_not_yet_valid_nbf(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-a")
    s.add_token("t.jwt", kid="rsa-a", sub="svc", jti="j1", exp=EXP, nbf=NOW + 100)
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["tokens"][0]["status"] == "expired"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Lease reconciliation
# --------------------------------------------------------------------------- #
def test_no_lease(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-a")
    s.add_token("t.jwt", kid="rsa-a", sub="svc", jti="j1", exp=EXP)
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["tokens"][0]["status"] == "no_lease"
    assert actual == expected


def test_lease_forged(tmp_path: Path) -> None:
    """A lease whose MAC was made with the wrong key is forged, not authentic."""
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-a")
    s.add_token("t.jwt", kid="rsa-a", sub="svc", jti="j1", exp=EXP)
    s.add_lease("j1", "svc", EXP, key=b"the-wrong-lease-key")
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["tokens"][0]["status"] == "lease_forged"
    assert obj["orphan_leases"] == []  # a forged lease is not authentic, so not an orphan
    assert actual == expected


def test_lease_mismatch_subject(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-a")
    s.add_token("t.jwt", kid="rsa-a", sub="svc", jti="j1", exp=EXP)
    s.add_lease("j1", "someone-else", EXP)  # authentic MAC, wrong subject
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["tokens"][0]["status"] == "lease_mismatch"
    assert obj["orphan_leases"] == ["j1"]
    assert actual == expected


def test_lease_mismatch_expiry(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_rsa_key("rsa-a")
    s.add_token("t.jwt", kid="rsa-a", sub="svc", jti="j1", exp=EXP)
    s.add_lease("j1", "svc", EXP + 1)  # authentic MAC, wrong not_after
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["tokens"][0]["status"] == "lease_mismatch"
    assert actual == expected


def test_orphan_lease_without_token(tmp_path: Path) -> None:
    """An authentic lease whose jti has no active token is an orphan."""
    s = base_snapshot(tmp_path)
    s.add_lease("j-ghost", "svc-ghost", EXP)  # authentic, but no token has jti j-ghost
    s.commit()
    actual, expected, obj = kit.run_and_expect(s, now=NOW)
    assert obj["orphan_leases"] == ["j-ghost"]
    assert obj["ok"] is False
    assert actual == expected


# --------------------------------------------------------------------------- #
# Determinism / semantics
# --------------------------------------------------------------------------- #
def test_repeated_runs_byte_identical(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    assert s.run(now=NOW) == s.run(now=NOW)


def test_semantic_change_flips_verdict(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    clean = s.run(now=NOW)
    (s.tokens / "t-rsa.jwt").write_text("garbage.garbage.garbage\n")
    dirty = s.run(now=NOW)
    assert clean != dirty
    assert b'"ok":true' in clean and b'"ok":false' in dirty


# --------------------------------------------------------------------------- #
# Randomized parity + branch coverage
# --------------------------------------------------------------------------- #
def test_random_snapshots_match_oracle(tmp_path: Path) -> None:
    import random

    seen = set()
    for i in range(14):
        rng = random.Random(0x5EED + i)
        s = kit.Snapshot(tmp_path / f"r{i}")
        s.add_rsa_key("rsa-a")
        s.add_hmac_key("hmac-a")
        s.add_rsa_key("rsa-retired", status="retired")

        plans = [
            ("active_rsa", "rsa-a", "svc1", "active"),
            ("active_hmac", "hmac-a", "svc2", "active"),
            ("retired", "rsa-retired", "svc3", "signed"),
            ("confuse", "rsa-a", "svc4", "confuse"),
            ("expired", "rsa-a", "svc5", "expired"),
            ("wrong_iss", "rsa-a", "svc6", "wrong_iss"),
            ("forged_lease", "rsa-a", "svc7", "forged"),
            ("mismatch", "rsa-a", "svc8", "mismatch"),
        ]
        rng.shuffle(plans)
        for idx, (tag, kid, sub, kind) in enumerate(plans):
            jti = f"j-{tag}-{rng.randint(1000, 9999)}"
            fid = f"{idx:02d}-{tag}.jwt"
            if kind == "confuse":
                s.add_token(fid, kid=kid, sub=sub, jti=jti, exp=EXP, sign="confuse")
            elif kind == "expired":
                s.add_token(fid, kid=kid, sub=sub, jti=jti, exp=NOW - 5)
            elif kind == "wrong_iss":
                s.add_token(fid, kid=kid, sub=sub, jti=jti, exp=EXP, iss="https://x.example")
            else:
                s.add_token(fid, kid=kid, sub=sub, jti=jti, exp=EXP)
            if kind == "active":
                s.add_lease(jti, sub, EXP)
            elif kind == "forged":
                s.add_lease(jti, sub, EXP, key=b"wrong")
            elif kind == "mismatch":
                s.add_lease(jti, sub, EXP + 7)
        s.commit()
        actual, expected, obj = kit.run_and_expect(s, now=NOW)
        assert actual == expected, f"parity failed on random snapshot {i}"
        seen.update(t["status"] for t in obj["tokens"])
    assert {"active", "key_retired", "bad_signature", "expired", "wrong_issuer",
            "lease_forged", "lease_mismatch"} <= seen


# --------------------------------------------------------------------------- #
# Default configuration (container only)
# --------------------------------------------------------------------------- #
def test_default_configuration_sample(tmp_path: Path) -> None:
    """With no env overrides the tool reads /app/data and audits the shipped sample."""
    if APP != Path("/app"):
        pytest.skip("default paths are container-absolute")
    data = APP / "data"
    assert (data / "jwks.json").is_file(), "shipped sample JWKS is missing"

    env = os.environ.copy()
    for name in ("JWKS_PATH", "TOKENS_DIR", "LEASES_PATH", "LEASE_KEY",
                 "AUDIT_ISSUER", "AUDIT_NOW"):
        env.pop(name, None)
    result = subprocess.run([kit.TOOL], capture_output=True, env=env, timeout=30)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    obj = json.loads(result.stdout)
    assert obj["ok"] is True, f"shipped sample did not audit clean: {obj}"
    assert obj["issuer"] == kit.ISSUER and obj["now"] == 0
    assert all(t["status"] == "active" for t in obj["tokens"])
