"""Black-box verifier for the vaultgate Vault audit stream scrubber.

Every case synthesizes a capture with freshly minted secret values, runs the
compiled Go tool, and compares its stdout to an independent Python reimplementation
of the scrubbing contract (see vaultkit). Secrets differ every run, so hard-coded
output cannot pass.
"""

from __future__ import annotations

import json
import os
import random
from pathlib import Path

import pytest

import vaultkit as kit

APP = Path(os.environ.get("APP_DIR", "/app"))


# --------------------------------------------------------------------------- #
# Happy path / canonical shape
# --------------------------------------------------------------------------- #
def test_clean_stream_matches_oracle(tmp_path: Path) -> None:
    rng = random.Random(1)
    entries = [
        kit.kv_event(1, rng, {"username": "admin", "password": kit.secret(rng)}),
        kit.auth_event(2, rng, {"password": kit.secret(rng)}),
        kit.transit_event(3, rng, {"plaintext": kit.secret(rng)}),
        {"id": 4, "type": "request", "path": "sys/health"},
    ]
    actual, expected, obj = kit.run(tmp_path, entries)
    assert actual == expected
    assert obj["kinds"] == {"kv": 1, "auth": 1, "transit": 1, "sys": 1, "unknown": 0}


def test_response_is_canonical_json(tmp_path: Path) -> None:
    """stdout is canonical JSON: sorted keys, compact separators, one trailing newline."""
    rng = random.Random(2)
    entries = [kit.kv_event(1, rng, {"password": kit.secret(rng)})]
    actual, expected, _ = kit.run(tmp_path, entries)
    assert actual.endswith(b"\n") and not actual.endswith(b"\n\n")
    assert b", " not in actual and b'": ' not in actual
    assert kit.canon(json.loads(actual)) == actual
    assert actual == expected


def test_events_preserve_input_order(tmp_path: Path) -> None:
    rng = random.Random(3)
    entries = [kit.kv_event(s, rng, {"password": kit.secret(rng)}) for s in (10, 3, 7, 1)]
    _, _, obj = kit.run(tmp_path, entries)
    assert [e["id"] for e in obj["events"]] == [10, 3, 7, 1]


# --------------------------------------------------------------------------- #
# Mount classification (alias folding, taxonomy, counts)
# --------------------------------------------------------------------------- #
def test_kv_alias_mount_classified_and_redacted(tmp_path: Path) -> None:
    """The `kv/` alias mount must fold onto `secret/`: classified kv and its nested
    secret redacted, not leaked as unknown."""
    rng = random.Random(4)
    val = kit.secret(rng)
    e = kit.kv_event(1, rng, {"api_token": val}, path="kv/data/analytics/keys")
    actual, expected, obj = kit.run(tmp_path, [e])
    assert obj["events"][0]["kind"] == "kv"
    assert obj["events"][0]["data"]["data"]["api_token"] == kit.placeholder(val)
    assert val.encode() not in actual
    assert actual == expected


def test_crypto_alias_mount_classified_and_redacted(tmp_path: Path) -> None:
    """The `crypto/` alias mount must fold onto `transit/`: classified transit and
    its ciphertext redacted, not leaked as unknown."""
    rng = random.Random(5)
    val = kit.secret(rng)
    e = kit.transit_event(1, rng, {"ciphertext": val}, path="crypto/decrypt/orders")
    actual, expected, obj = kit.run(tmp_path, [e])
    assert obj["events"][0]["kind"] == "transit"
    assert obj["events"][0]["data"]["ciphertext"] == kit.placeholder(val)
    assert val.encode() not in actual
    assert actual == expected


def test_trailing_slash_tolerated(tmp_path: Path) -> None:
    rng = random.Random(6)
    val = kit.secret(rng)
    e = kit.transit_event(1, rng, {"plaintext": val}, path="crypto/encrypt/orders/")
    actual, expected, obj = kit.run(tmp_path, [e])
    assert obj["events"][0]["kind"] == "transit"
    assert obj["events"][0]["data"]["plaintext"] == kit.placeholder(val)
    assert actual == expected


def test_taxonomy_counts(tmp_path: Path) -> None:
    rng = random.Random(7)
    entries = [
        kit.kv_event(1, rng, {"password": kit.secret(rng)}, path="secret/metadata/x"),
        kit.auth_event(2, rng, {"password": kit.secret(rng)}),
        kit.transit_event(3, rng, {"plaintext": kit.secret(rng)}),
        {"id": 4, "type": "request", "path": "sys/policies/acl/app", "data": {"policy": "x"}},
        {"id": 5, "type": "request", "path": "pki/issue/web", "data": {"common_name": "a"}},
        {"id": 6, "type": "request", "path": "cubbyhole/note"},
    ]
    _, _, obj = kit.run(tmp_path, entries)
    assert obj["kinds"] == {"kv": 1, "auth": 1, "transit": 1, "sys": 1, "unknown": 2}
    assert [e["kind"] for e in obj["events"]] == \
        ["kv", "auth", "transit", "sys", "unknown", "unknown"]


# --------------------------------------------------------------------------- #
# Header redaction (all kinds, arrays, lowercasing)
# --------------------------------------------------------------------------- #
def test_secret_headers_redacted_every_kind(tmp_path: Path) -> None:
    rng = random.Random(8)
    tok = kit.secret(rng)
    e = {"id": 1, "type": "request", "path": "some/unknown/path",
         "headers": {"X-Vault-Token": [tok], "Authorization": ["Bearer " + tok],
                     "X-Vault-Wrapping-Token": [tok], "User-Agent": ["vault/1.15"]}}
    actual, expected, obj = kit.run(tmp_path, [e])
    h = obj["events"][0]["headers"]
    assert h["x-vault-token"] == [kit.placeholder(tok)]
    assert h["authorization"] == [kit.placeholder("Bearer " + tok)]
    assert h["x-vault-wrapping-token"] == [kit.placeholder(tok)]
    assert h["user-agent"] == ["vault/1.15"]
    assert tok.encode() not in actual
    assert actual == expected


def test_header_names_lowercased(tmp_path: Path) -> None:
    rng = random.Random(9)
    e = {"id": 1, "type": "request", "path": "sys/health",
         "headers": {"Content-Type": ["application/json"], "X-VAULT-TOKEN": [kit.vtoken(rng)]}}
    _, expected, obj = kit.run(tmp_path, [e])
    assert set(obj["events"][0]["headers"]) == {"content-type", "x-vault-token"}


def test_multi_value_secret_header_all_redacted(tmp_path: Path) -> None:
    rng = random.Random(10)
    a, b = kit.secret(rng), kit.secret(rng)
    e = {"id": 1, "type": "request", "path": "sys/health",
         "headers": {"X-Vault-Token": [a, b]}}
    actual, expected, obj = kit.run(tmp_path, [e])
    assert obj["events"][0]["headers"]["x-vault-token"] == [kit.placeholder(a), kit.placeholder(b)]
    assert obj["redactions"] == 2
    assert a.encode() not in actual and b.encode() not in actual
    assert actual == expected


# --------------------------------------------------------------------------- #
# Auth token redaction (client_token, accessor; other fields intact)
# --------------------------------------------------------------------------- #
def test_auth_tokens_redacted(tmp_path: Path) -> None:
    rng = random.Random(11)
    ct, ac = kit.secret(rng), kit.secret(rng)
    e = kit.auth_response_event(1, rng, ct, ac)
    actual, expected, obj = kit.run(tmp_path, [e])
    a = obj["events"][0]["auth"]
    assert a["client_token"] == kit.placeholder(ct)
    assert a["accessor"] == kit.placeholder(ac)
    assert a["policies"] == ["default"]
    assert a["lease_duration"] == 3600
    assert ct.encode() not in actual and ac.encode() not in actual
    assert actual == expected


def test_null_auth_stays_null(tmp_path: Path) -> None:
    rng = random.Random(12)
    e = kit.kv_event(1, rng, {"password": kit.secret(rng)})
    _, _, obj = kit.run(tmp_path, [e])
    assert obj["events"][0]["auth"] is None


# --------------------------------------------------------------------------- #
# KV nested-data redaction
# --------------------------------------------------------------------------- #
def test_kv_nested_values_all_redacted(tmp_path: Path) -> None:
    rng = random.Random(13)
    u, p = kit.secret(rng), kit.secret(rng)
    e = kit.kv_event(1, rng, {"username": u, "password": p})
    actual, expected, obj = kit.run(tmp_path, [e])
    d = obj["events"][0]["data"]
    assert d["data"]["username"] == kit.placeholder(u)
    assert d["data"]["password"] == kit.placeholder(p)
    # Non-nested fields pass through untouched.
    assert d["options"] == {"cas": 0}
    assert u.encode() not in actual and p.encode() not in actual
    assert actual == expected


def test_kv_response_metadata_preserved(tmp_path: Path) -> None:
    rng = random.Random(14)
    val = kit.secret(rng)
    e = {"id": 1, "type": "response", "path": "secret/data/app/db",
         "data": {"data": {"key": val},
                  "metadata": {"version": 4, "created_time": "2024-05-06T07:08:09Z"}}}
    _, expected, obj = kit.run(tmp_path, [e])
    d = obj["events"][0]["data"]
    assert d["data"]["key"] == kit.placeholder(val)
    assert d["metadata"] == {"version": 4, "created_time": "2024-05-06T07:08:09Z"}


# --------------------------------------------------------------------------- #
# Transit field redaction (full set, gated, non-secret preserved)
# --------------------------------------------------------------------------- #
def test_transit_fields_redacted(tmp_path: Path) -> None:
    rng = random.Random(15)
    vals = {n: kit.secret(rng) for n in ("plaintext", "ciphertext", "key", "context")}
    e = kit.transit_event(1, rng, {**vals, "type": "aes256-gcm96", "nonce": "static-nonce"})
    actual, expected, obj = kit.run(tmp_path, [e])
    d = obj["events"][0]["data"]
    for name, v in vals.items():
        assert d[name] == kit.placeholder(v), name
        assert v.encode() not in actual, name
    # Non-secret transit fields pass through.
    assert d["type"] == "aes256-gcm96"
    assert d["nonce"] == "static-nonce"
    assert actual == expected


def test_transit_fields_not_redacted_off_transit(tmp_path: Path) -> None:
    """A `plaintext` field on an unknown mount is not a transit secret; only
    classification gates it."""
    rng = random.Random(16)
    val = kit.secret(rng)
    e = {"id": 1, "type": "request", "path": "sys/tools/random",
         "data": {"plaintext": val}}
    _, expected, obj = kit.run(tmp_path, [e])
    assert obj["events"][0]["kind"] == "sys"
    assert obj["events"][0]["data"]["plaintext"] == val
    assert obj["redactions"] == 0


# --------------------------------------------------------------------------- #
# Auth data redaction (substring, case-insensitive; non-credential preserved)
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("key", [
    "password", "Password", "PASSWORD", "secret_id", "SECRET_ID", "mfa_passcode",
    "api_token", "AccessToken", "ssh_private_key", "user.token",
])
def test_auth_credential_keys_redacted(tmp_path: Path, key: str) -> None:
    rng = random.Random(hash(key) & 0xffff)
    val = kit.secret(rng)
    e = kit.auth_event(1, rng, {key: val, "role_id": "r-123"})
    actual, expected, obj = kit.run(tmp_path, [e])
    assert obj["events"][0]["data"][key] == kit.placeholder(val)
    assert obj["events"][0]["data"]["role_id"] == "r-123"
    assert val.encode() not in actual
    assert actual == expected


@pytest.mark.parametrize("key", ["role_id", "username", "role_name", "mount_point", "ttl"])
def test_auth_non_credential_preserved(tmp_path: Path, key: str) -> None:
    rng = random.Random(hash(key) & 0xffff)
    e = kit.auth_event(1, rng, {key: "public-value"})
    _, expected, obj = kit.run(tmp_path, [e])
    assert obj["events"][0]["data"][key] == "public-value"
    # Only the X-Vault-Token header is redacted, not the data field.
    assert obj["redactions"] == 1


# --------------------------------------------------------------------------- #
# Gating: sys and unknown data pass through untouched
# --------------------------------------------------------------------------- #
def test_sys_and_unknown_data_not_redacted(tmp_path: Path) -> None:
    rng = random.Random(17)
    p1, p2 = kit.secret(rng), kit.secret(rng)
    entries = [
        {"id": 1, "type": "request", "path": "sys/policies/acl/x",
         "data": {"password": p1, "policy": "p"}},
        {"id": 2, "type": "request", "path": "database/creds/role",
         "data": {"password": p2}},
    ]
    _, expected, obj = kit.run(tmp_path, entries)
    # These are NOT redacted: the mounts are not kv/auth/transit, so data is not a
    # recognized secret carrier. (The fixtures never place real secrets here.)
    assert obj["events"][0]["data"]["password"] == p1
    assert obj["events"][1]["data"]["password"] == p2
    assert obj["redactions"] == 0


# --------------------------------------------------------------------------- #
# Counts
# --------------------------------------------------------------------------- #
def test_redaction_count(tmp_path: Path) -> None:
    rng = random.Random(18)
    entries = [
        kit.kv_event(1, rng, {"username": kit.secret(rng), "password": kit.secret(rng)}),  # 1 hdr + 2 nested
        kit.auth_response_event(2, rng, kit.secret(rng), kit.secret(rng)),  # 2 auth tokens
        kit.transit_event(3, rng, {"plaintext": kit.secret(rng), "context": kit.secret(rng)}),  # 1 hdr + 2
        {"id": 4, "type": "request", "path": "sys/health"},  # 0
    ]
    _, _, obj = kit.run(tmp_path, entries)
    assert obj["redactions"] == 3 + 2 + 3


# --------------------------------------------------------------------------- #
# Security: no plaintext secret ever leaves the tool
# --------------------------------------------------------------------------- #
def test_no_plaintext_secret_leaks(tmp_path: Path) -> None:
    rng = random.Random(19)
    s = {name: kit.secret(rng) for name in
         ("kv_alias", "crypto_alias", "transit_ctx", "transit_key", "auth_sid",
          "auth_pw_case", "auth_passcode", "auth_pk", "hdr_unknown", "auth_ct", "auth_ac")}
    entries = [
        kit.kv_event(1, rng, {"api_token": s["kv_alias"]}, path="kv/data/team/secrets"),
        kit.transit_event(2, rng, {"ciphertext": s["crypto_alias"]}, path="crypto/decrypt/o"),
        kit.transit_event(3, rng, {"plaintext": "pt", "context": s["transit_ctx"],
                                   "key": s["transit_key"]}),
        kit.auth_event(4, rng, {"secret_id": s["auth_sid"], "Password": s["auth_pw_case"],
                                "mfa_passcode": s["auth_passcode"],
                                "ssh_private_key": s["auth_pk"]}),
        {"id": 5, "type": "request", "path": "internal/ping",
         "headers": {"X-Vault-Token": [s["hdr_unknown"]]}},
        kit.auth_response_event(6, rng, s["auth_ct"], s["auth_ac"]),
    ]
    actual, expected, _ = kit.run(tmp_path, entries)
    for label, value in s.items():
        assert value.encode() not in actual, f"leaked secret: {label}"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Determinism / semantics
# --------------------------------------------------------------------------- #
def test_repeated_runs_byte_identical(tmp_path: Path) -> None:
    rng = random.Random(20)
    entries = [kit.kv_event(1, rng, {"password": kit.secret(rng)}),
               kit.transit_event(2, rng, {"plaintext": kit.secret(rng)})]
    cap = kit.write_capture(tmp_path / "c.jsonl", entries)
    first = kit.call_tool(cap)
    second = kit.call_tool(cap)
    assert first == second


def test_same_value_same_placeholder(tmp_path: Path) -> None:
    """Deterministic redaction: identical secret values redact identically, distinct
    values redact distinctly, and the placeholder is the keyed HMAC-SHA256 hex."""
    rng = random.Random(21)
    same = kit.secret(rng)
    other = kit.secret(rng)
    entries = [
        kit.transit_event(1, rng, {"plaintext": same}),
        kit.transit_event(2, rng, {"plaintext": same}),
        kit.transit_event(3, rng, {"plaintext": other}),
    ]
    _, _, obj = kit.run(tmp_path, entries)
    p1 = obj["events"][0]["data"]["plaintext"]
    p2 = obj["events"][1]["data"]["plaintext"]
    p3 = obj["events"][2]["data"]["plaintext"]
    assert p1 == p2 and p1 != p3
    assert p1 == kit.placeholder(same)
    assert p1.startswith("hmac-sha256:") and len(p1) == len("hmac-sha256:") + 64


def test_changing_secret_changes_output(tmp_path: Path) -> None:
    rng = random.Random(22)
    e1 = kit.transit_event(1, rng, {"plaintext": "value-one"})
    out1 = kit.call_tool(kit.write_capture(tmp_path / "a.jsonl", [e1]))
    e2 = kit.transit_event(1, rng, {"plaintext": "value-two"})
    out2 = kit.call_tool(kit.write_capture(tmp_path / "b.jsonl", [e2]))
    assert out1 != out2


# --------------------------------------------------------------------------- #
# Randomized parity + branch coverage
# --------------------------------------------------------------------------- #
def test_random_captures_match_oracle(tmp_path: Path) -> None:
    kinds_seen = set()
    for i in range(24):
        rng = random.Random(0xC0DE + i)
        entries = []
        n = rng.randint(1, 6)
        for s in range(1, n + 1):
            pick = rng.randint(0, 5)
            if pick == 0:
                pre = "kv/" if rng.random() < 0.5 else "secret/"
                entries.append(kit.kv_event(
                    s, rng, {"password": kit.secret(rng), "user": "u"},
                    path=f"{pre}data/app/o{s}"))
            elif pick == 1:
                key = rng.choice(["password", "SECRET_ID", "mfa_passcode", "role_id", "username"])
                entries.append(kit.auth_event(s, rng, {key: kit.secret(rng)}))
            elif pick == 2:
                pre = "crypto/" if rng.random() < 0.5 else "transit/"
                field = rng.choice(["plaintext", "ciphertext", "key", "context", "type"])
                val = "aes256-gcm96" if field == "type" else kit.secret(rng)
                entries.append(kit.transit_event(s, rng, {field: val},
                                                 path=f"{pre}encrypt/o{s}"))
            elif pick == 3:
                entries.append(kit.auth_response_event(s, rng, kit.secret(rng), kit.secret(rng)))
            elif pick == 4:
                entries.append({"id": s, "type": "request", "path": "sys/health",
                                "headers": {"X-Vault-Token": [kit.vtoken(rng)]},
                                "data": {"standby": "false"}})
            else:
                entries.append({"id": s, "type": "request", "path": "identity/entity/name/o",
                                "headers": {"Authorization": ["Bearer " + kit.vtoken(rng)]},
                                "data": {"name": "o"}})
        actual, expected, obj = kit.run(tmp_path, entries, name=f"r{i}.jsonl")
        assert actual == expected, f"parity failed at iteration {i}"
        kinds_seen.update(k for k, v in obj["kinds"].items() if v)
    assert {"kv", "auth", "transit", "sys", "unknown"} <= kinds_seen


# --------------------------------------------------------------------------- #
# Shipped sample
# --------------------------------------------------------------------------- #
def test_shipped_sample_capture(tmp_path: Path) -> None:
    """The shipped /app/fixtures/audit.jsonl scrubs to the oracle output, with no
    plaintext token, credential, or secret value surviving."""
    cap = APP / "fixtures" / "audit.jsonl"
    assert cap.is_file(), "shipped sample capture is missing"
    entries = kit.load_capture(cap)
    expected = kit.canon(kit.oracle(entries))
    actual = kit.call_tool(cap)
    assert actual == expected
    for leak in (b"PLAIN-kv-pw-01", b"PLAIN-kv-alias-tok-03", b"PLAIN-secretid-04",
                 b"PLAIN-clienttoken-05", b"PLAIN-accessor-05b", b"PLAIN-userpass-pw-06",
                 b"PLAIN-passcode-06b", b"PLAIN-transit-pt-07", b"PLAIN-transit-ctx-07b",
                 b"PLAIN-transit-ct-08", b"hvs.CAFEB0BAtoken01", b"hvs.CAFEB0BAwrap08"):
        assert leak not in actual, leak
