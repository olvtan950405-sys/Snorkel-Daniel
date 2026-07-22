"""Black-box verifier for the deploygate deploy-webhook authorization gate.

Every case mints a fresh SQLite key ring / policy / nonce ledger and a webhook request,
runs the PHP tool, and compares its stdout to an independent Python reimplementation of
the contract (see deploykit). Secrets differ per case, so hard-coded output cannot pass.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

import deploykit as kit

APP = Path(os.environ.get("APP_DIR", "/app"))
NOW = 1_700_000_000


def clean_scenario(tmp_path: Path) -> tuple[kit.Scenario, dict]:
    """One active key, a policy matching the sample lock, and a request that authorizes."""
    s = kit.Scenario(tmp_path)
    s.add_key("deploy-2026", status="active")
    lock = kit.sample_lock()
    s.set_policy(lock)
    s.commit()
    req = s.signed_request(key_id="deploy-2026", composer_lock=lock, timestamp=NOW, nonce="n-1")
    return s, req


# --------------------------------------------------------------------------- #
# Happy path / shape
# --------------------------------------------------------------------------- #
def test_clean_request_authorized(tmp_path: Path) -> None:
    s, req = clean_scenario(tmp_path)
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "authorized"
    assert obj["authorized"] is True
    assert obj["key_id"] == "deploy-2026"
    assert len(obj["fingerprint"]) == 64
    assert actual == expected


def test_response_is_canonical_json(tmp_path: Path) -> None:
    s, req = clean_scenario(tmp_path)
    actual, expected, _ = s.run_and_expect(req, NOW)
    assert actual.endswith(b"\n") and not actual.endswith(b"\n\n")
    assert b", " not in actual and b": " not in actual
    assert list(json.loads(actual).keys()) == ["authorized", "fingerprint", "key_id", "status"]
    assert actual == expected


# --------------------------------------------------------------------------- #
# malformed
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("mutate", [
    lambda r: r.pop("method"),
    lambda r: r.__setitem__("path", ""),
    lambda r: r.__setitem__("timestamp", "1700000000"),   # string, not int
    lambda r: r.__setitem__("timestamp", 1700000000.5),   # fractional
    lambda r: r.__setitem__("timestamp", True),           # bool
    lambda r: r.pop("nonce"),
    lambda r: r.pop("signature"),
    lambda r: r.pop("composer_lock"),
    lambda r: r.__setitem__("composer_lock", "not-an-object"),
    lambda r: r.__setitem__("composer_lock", {"packages": "not-a-list"}),
    lambda r: r.__setitem__("composer_lock", {"packages": [{"name": "x/y"}]}),  # no version
    lambda r: r.__setitem__("composer_lock", {"packages": [{"name": "", "version": "1"}]}),
])
def test_malformed_requests(tmp_path: Path, mutate) -> None:
    s, req = clean_scenario(tmp_path)
    mutate(req)
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "malformed"
    assert obj["fingerprint"] == ""
    assert actual == expected


def test_malformed_still_echoes_string_key_id(tmp_path: Path) -> None:
    s, req = clean_scenario(tmp_path)
    req.pop("nonce")                       # malformed, but key_id is still a string
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "malformed"
    assert obj["key_id"] == "deploy-2026"
    assert actual == expected


# --------------------------------------------------------------------------- #
# key ring: unknown / revoked / rollover
# --------------------------------------------------------------------------- #
def test_unknown_key(tmp_path: Path) -> None:
    s = kit.Scenario(tmp_path)
    s.add_key("deploy-2026", status="active")
    lock = kit.sample_lock()
    s.set_policy(lock)
    s.commit()
    req = s.signed_request(key_id="deploy-ghost", composer_lock=lock, timestamp=NOW, nonce="n-1",
                           sign_key="deploy-2026")
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "unknown_key"
    assert actual == expected


def test_revoked_key_after_rollover(tmp_path: Path) -> None:
    """A request signed with a genuinely valid signature from a rolled-over key is
    rejected because the key's status is no longer active."""
    s = kit.Scenario(tmp_path)
    s.add_key("deploy-2025", status="retired")
    s.add_key("deploy-2026", status="active")
    lock = kit.sample_lock()
    s.set_policy(lock)
    s.commit()
    req = s.signed_request(key_id="deploy-2025", composer_lock=lock, timestamp=NOW, nonce="n-1")
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "revoked_key", "a retired key must not authorize"
    assert obj["authorized"] is False
    assert actual == expected


def test_duplicate_key_id_first_row_wins(tmp_path: Path) -> None:
    """Two rows share a key_id; the first (smallest rowid) is used — here an active key,
    so a signature under its secret authorizes."""
    s = kit.Scenario(tmp_path)
    first = s.add_key("deploy-x", status="active")
    s.add_key("deploy-x", status="retired")          # later row, ignored
    lock = kit.sample_lock()
    s.set_policy(lock)
    s.commit()
    req = {"method": "POST", "path": "/v1/deploy/authorize", "key_id": "deploy-x",
           "timestamp": NOW, "nonce": "n-1", "composer_lock": lock}
    req["signature"] = kit.hmac_hex(first, kit.canonical(req, kit.fingerprint(lock)))
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "authorized"
    assert actual == expected


# --------------------------------------------------------------------------- #
# timestamp window (both directions)
# --------------------------------------------------------------------------- #
def test_stale_timestamp_in_the_past(tmp_path: Path) -> None:
    s, _ = clean_scenario(tmp_path)
    req = s.signed_request(key_id="deploy-2026", composer_lock=kit.sample_lock(),
                           timestamp=NOW - 1000, nonce="n-old")
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "stale_timestamp"
    assert actual == expected


def test_stale_timestamp_in_the_future(tmp_path: Path) -> None:
    s, _ = clean_scenario(tmp_path)
    req = s.signed_request(key_id="deploy-2026", composer_lock=kit.sample_lock(),
                           timestamp=NOW + 1000, nonce="n-fut")
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "stale_timestamp"
    assert actual == expected


def test_timestamp_at_window_edge_is_fresh(tmp_path: Path) -> None:
    s, _ = clean_scenario(tmp_path)
    req = s.signed_request(key_id="deploy-2026", composer_lock=kit.sample_lock(),
                           timestamp=NOW - kit.DEFAULT_WINDOW, nonce="n-edge")
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "authorized"     # exactly at the edge is within the window
    assert actual == expected


# --------------------------------------------------------------------------- #
# signature binding / tampering
# --------------------------------------------------------------------------- #
def test_bad_signature_flipped_bytes(tmp_path: Path) -> None:
    s, req = clean_scenario(tmp_path)
    req["signature"] = ("f" * 64) if not req["signature"].startswith("f") else ("0" * 64)
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "bad_signature"
    assert actual == expected


def test_lock_tampered_after_signing_is_bad_signature(tmp_path: Path) -> None:
    """Signed over the original lock but submitted with a different dependency set: the
    fingerprint is bound into the signature, so it must fail."""
    s = kit.Scenario(tmp_path)
    s.add_key("deploy-2026", status="active")
    original = kit.sample_lock()
    tampered = kit.sample_lock(mono="9.9.9")            # different identity
    s.set_policy(tampered)                              # even if the swap targets policy...
    s.commit()
    req = s.signed_request(key_id="deploy-2026", composer_lock=tampered, timestamp=NOW,
                           nonce="n-1", sign_lock=original)
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "bad_signature", "lock swap not bound into the signature"
    assert actual == expected


@pytest.mark.parametrize("field,value", [
    ("path", "/v1/deploy/authorize/../../root"),
    ("method", "GET"),
    ("nonce", "n-swapped"),
    ("timestamp", NOW + 5),
    ("key_id", "deploy-other"),
])
def test_routing_field_tampered_after_signing(tmp_path: Path, field, value) -> None:
    s = kit.Scenario(tmp_path)
    s.add_key("deploy-2026", status="active")
    s.add_key("deploy-other", status="active")
    lock = kit.sample_lock()
    s.set_policy(lock)
    s.commit()
    req = s.signed_request(key_id="deploy-2026", composer_lock=lock, timestamp=NOW, nonce="n-1")
    req[field] = value                                  # mutate a signed field
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "bad_signature"
    assert actual == expected


# --------------------------------------------------------------------------- #
# lockfile fingerprint canonicalization
# --------------------------------------------------------------------------- #
def test_fingerprint_stable_under_reorder_and_volatile_fields(tmp_path: Path) -> None:
    """A lock reordered and re-decorated with different volatile metadata, but the same
    package identities, has the same fingerprint and still authorizes."""
    s = kit.Scenario(tmp_path)
    s.add_key("deploy-2026", status="active")
    policy_lock = kit.sample_lock()
    s.set_policy(policy_lock)
    s.commit()
    submitted = {
        "content-hash": "ffffffffffffffff",             # volatile: differs
        "packages": [
            {"name": "psr/log", "version": "3.0.0",     # reordered
             "source": {"type": "git", "reference": "zzzz"}},
            {"name": "monolog/monolog", "version": "3.5.0",
             "time": "2099-12-31T00:00:00+00:00"},       # volatile: differs
        ],
        "packages-dev": [{"name": "phpunit/phpunit", "version": "11.0.0"}],
    }
    req = s.signed_request(key_id="deploy-2026", composer_lock=submitted, timestamp=NOW, nonce="n-1")
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "authorized"
    assert obj["fingerprint"] == kit.fingerprint(policy_lock)
    assert actual == expected


def test_policy_mismatch_on_version_bump(tmp_path: Path) -> None:
    s = kit.Scenario(tmp_path)
    s.add_key("deploy-2026", status="active")
    s.set_policy(kit.sample_lock())                     # policy pins monolog 3.5.0
    s.commit()
    bumped = kit.sample_lock(mono="3.6.0")
    req = s.signed_request(key_id="deploy-2026", composer_lock=bumped, timestamp=NOW, nonce="n-1")
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "policy_mismatch"
    assert obj["fingerprint"] == kit.fingerprint(bumped)
    assert actual == expected


def test_policy_mismatch_on_extra_dependency(tmp_path: Path) -> None:
    s = kit.Scenario(tmp_path)
    s.add_key("deploy-2026", status="active")
    s.set_policy(kit.sample_lock())
    s.commit()
    extra = kit.sample_lock()
    extra["packages"].append({"name": "guzzlehttp/guzzle", "version": "7.8.0"})
    req = s.signed_request(key_id="deploy-2026", composer_lock=extra, timestamp=NOW, nonce="n-1")
    actual, expected, obj = s.run_and_expect(req, NOW)
    assert obj["status"] == "policy_mismatch"
    assert actual == expected


# --------------------------------------------------------------------------- #
# nonce replay / atomic recording
# --------------------------------------------------------------------------- #
def test_replay_same_nonce_is_rejected(tmp_path: Path) -> None:
    s, req = clean_scenario(tmp_path)
    a1, e1, o1 = s.run_and_expect(req, NOW)
    assert o1["status"] == "authorized"
    assert a1 == e1
    a2, e2, o2 = s.run_and_expect(req, NOW)
    assert o2["status"] == "replayed", "the nonce was not recorded durably"
    assert o2["authorized"] is False
    assert a2 == e2


def test_distinct_nonce_after_authorize_is_allowed(tmp_path: Path) -> None:
    s, req1 = clean_scenario(tmp_path)
    a1, e1, o1 = s.run_and_expect(req1, NOW)
    assert o1["status"] == "authorized" and a1 == e1
    req2 = s.signed_request(key_id="deploy-2026", composer_lock=kit.sample_lock(),
                            timestamp=NOW, nonce="n-2")
    a2, e2, o2 = s.run_and_expect(req2, NOW)
    assert o2["status"] == "authorized"
    assert a2 == e2


def test_failed_attempt_does_not_burn_nonce(tmp_path: Path) -> None:
    """A rejected request must not consume its nonce: a later valid request with the same
    nonce still authorizes."""
    s = kit.Scenario(tmp_path)
    s.add_key("deploy-2026", status="active")
    lock = kit.sample_lock()
    s.set_policy(lock)
    s.commit()
    bad = s.signed_request(key_id="deploy-2026", composer_lock=lock, timestamp=NOW, nonce="shared")
    bad["signature"] = "0" * 64
    a1, e1, o1 = s.run_and_expect(bad, NOW)
    assert o1["status"] == "bad_signature" and a1 == e1
    good = s.signed_request(key_id="deploy-2026", composer_lock=lock, timestamp=NOW, nonce="shared")
    a2, e2, o2 = s.run_and_expect(good, NOW)
    assert o2["status"] == "authorized", "a failed attempt wrongly consumed the nonce"
    assert a2 == e2


def test_same_nonce_different_key_is_allowed(tmp_path: Path) -> None:
    s = kit.Scenario(tmp_path)
    s.add_key("deploy-a", status="active")
    s.add_key("deploy-b", status="active")
    lock = kit.sample_lock()
    s.set_policy(lock)
    s.commit()
    ra = s.signed_request(key_id="deploy-a", composer_lock=lock, timestamp=NOW, nonce="shared")
    rb = s.signed_request(key_id="deploy-b", composer_lock=lock, timestamp=NOW, nonce="shared")
    a1, e1, o1 = s.run_and_expect(ra, NOW)
    a2, e2, o2 = s.run_and_expect(rb, NOW)
    assert o1["status"] == "authorized" and o2["status"] == "authorized"
    assert a1 == e1 and a2 == e2


# --------------------------------------------------------------------------- #
# determinism / semantic sensitivity
# --------------------------------------------------------------------------- #
def test_repeated_runs_byte_identical(tmp_path: Path) -> None:
    """Determinism on a non-mutating decision (bad_signature does not touch the ledger)."""
    s, req = clean_scenario(tmp_path)
    req["signature"] = "0" * 64
    assert s.run(req, NOW) == s.run(req, NOW)


def test_semantic_change_flips_verdict(tmp_path: Path) -> None:
    s = kit.Scenario(tmp_path)
    s.add_key("deploy-2026", status="active")
    s.set_policy(kit.sample_lock())
    s.commit()
    ok = s.signed_request(key_id="deploy-2026", composer_lock=kit.sample_lock(), timestamp=NOW, nonce="a")
    clean = s.run(ok, NOW)
    bumped = s.signed_request(key_id="deploy-2026", composer_lock=kit.sample_lock(mono="4.0.0"),
                              timestamp=NOW, nonce="b")
    dirty = s.run(bumped, NOW)
    assert clean != dirty
    assert b'"status":"authorized"' in clean and b'"status":"policy_mismatch"' in dirty


# --------------------------------------------------------------------------- #
# randomized parity + branch coverage
# --------------------------------------------------------------------------- #
def test_random_cases_match_oracle(tmp_path: Path) -> None:
    import random

    kinds = ["ok", "revoked", "unknown", "stale", "badsig", "tamper", "policy", "malformed"]
    seen = set()
    for i in range(len(kinds) * 2):
        rng = random.Random(0xDEB10 + i)
        s = kit.Scenario(tmp_path / f"r{i}")
        s.add_key("deploy-2025", status="retired")
        s.add_key("deploy-2026", status="active")
        lock = kit.sample_lock(mono=f"3.{rng.randint(0, 4)}.0")
        s.set_policy(lock)
        s.commit()

        kind = kinds[i % len(kinds)]         # cycle so every status is exercised
        nonce = f"n-{i}"
        now = NOW + rng.randint(-3, 3)
        if kind == "ok":
            req = s.signed_request(key_id="deploy-2026", composer_lock=lock, timestamp=now, nonce=nonce)
        elif kind == "revoked":
            req = s.signed_request(key_id="deploy-2025", composer_lock=lock, timestamp=now, nonce=nonce)
        elif kind == "unknown":
            req = s.signed_request(key_id="deploy-ghost", composer_lock=lock, timestamp=now,
                                   nonce=nonce, sign_key="deploy-2026")
        elif kind == "stale":
            req = s.signed_request(key_id="deploy-2026", composer_lock=lock,
                                   timestamp=now + rng.choice([-5000, 5000]), nonce=nonce)
        elif kind == "badsig":
            req = s.signed_request(key_id="deploy-2026", composer_lock=lock, timestamp=now, nonce=nonce)
            req["signature"] = "a" * 64
        elif kind == "tamper":
            req = s.signed_request(key_id="deploy-2026", composer_lock=lock, timestamp=now,
                                   nonce=nonce, sign_lock=kit.sample_lock(mono="0.0.1"))
        elif kind == "policy":
            other = kit.sample_lock(psr="99.0.0")
            req = s.signed_request(key_id="deploy-2026", composer_lock=other, timestamp=now, nonce=nonce)
        else:  # malformed
            req = s.signed_request(key_id="deploy-2026", composer_lock=lock, timestamp=now, nonce=nonce)
            req["timestamp"] = "not-an-int"

        actual, expected, obj = s.run_and_expect(req, now)
        assert actual == expected, f"parity failed on random case {i} ({kind})"
        seen.add(obj["status"])
    assert {"authorized", "revoked_key", "unknown_key", "stale_timestamp",
            "bad_signature", "policy_mismatch", "malformed"} <= seen


# --------------------------------------------------------------------------- #
# default configuration (container only)
# --------------------------------------------------------------------------- #
def test_default_configuration_sample(tmp_path: Path) -> None:
    """With the shipped database and request, the sample authorizes."""
    if APP != Path("/app"):
        pytest.skip("default paths are container-absolute")
    reqfile = APP / "data" / "sample-request.json"
    assert reqfile.is_file(), "shipped sample request is missing"

    env = os.environ.copy()
    for name in ("DEPLOYGATE_DB", "DEPLOYGATE_WINDOW_SEC"):
        env.pop(name, None)
    env["DEPLOYGATE_NOW"] = "1750000000"        # the sample request's timestamp
    result = subprocess.run([kit.PHP, kit.ENTRY, str(reqfile)],
                            capture_output=True, env=env, timeout=60)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    obj = json.loads(result.stdout)
    assert obj["status"] == "authorized", f"shipped sample did not authorize: {obj}"
    assert obj["authorized"] is True
    assert obj["key_id"] == "deploy-2026"
