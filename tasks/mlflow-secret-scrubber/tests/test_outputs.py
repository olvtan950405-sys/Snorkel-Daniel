"""Black-box verifier for the mlgate MLflow request scrubber.

Every case synthesizes a capture with freshly minted secret values, runs the
compiled Go tool, and compares its stdout to an independent Python reimplementation
of the scrubbing contract (see scrubkit). Secrets differ every run, so hard-coded
output cannot pass.
"""

from __future__ import annotations

import json
import os
import random
from pathlib import Path

import pytest

import scrubkit as kit

APP = Path(os.environ.get("APP_DIR", "/app"))


# --------------------------------------------------------------------------- #
# Happy path / canonical shape
# --------------------------------------------------------------------------- #
def test_clean_stream_matches_oracle(tmp_path: Path) -> None:
    rng = random.Random(1)
    entries = [kit.generic_entry(1, rng),
               kit.set_tag_entry(2, rng, "db_password", kit.secret(rng)),
               kit.artifact_entry(3, rng, params={"X-Amz-Signature": kit.secret(rng)})]
    actual, expected, obj = kit.run(tmp_path, entries)
    assert actual == expected
    assert obj["kinds"] == {"artifact": 1, "generic": 1, "tag": 1, "unknown": 0}


def test_response_is_canonical_json(tmp_path: Path) -> None:
    """stdout is canonical JSON: sorted keys, compact separators, one trailing newline."""
    rng = random.Random(2)
    entries = [kit.generic_entry(1, rng)]
    actual, expected, _ = kit.run(tmp_path, entries)
    assert actual.endswith(b"\n") and not actual.endswith(b"\n\n")
    assert b", " not in actual and b'": ' not in actual
    assert kit.canon(json.loads(actual)) == actual
    assert actual == expected


def test_entries_preserve_input_order(tmp_path: Path) -> None:
    rng = random.Random(3)
    entries = [kit.generic_entry(s, rng) for s in (10, 3, 7, 1)]
    _, _, obj = kit.run(tmp_path, entries)
    assert [e["seq"] for e in obj["entries"]] == [10, 3, 7, 1]


# --------------------------------------------------------------------------- #
# Endpoint classification (preview folding, trailing slash, taxonomy)
# --------------------------------------------------------------------------- #
def test_preview_artifact_is_classified_and_redacted(tmp_path: Path) -> None:
    """A preview artifact route must fold onto the GA route: classified artifact and
    its presigned parameters redacted, not leaked as unknown."""
    rng = random.Random(4)
    sig = kit.secret(rng)
    e = kit.artifact_entry(1, rng,
                           path="/api/2.0/preview/mlflow-artifacts/artifacts/d/train.csv",
                           params={"sig": sig})
    actual, expected, obj = kit.run(tmp_path, [e])
    assert obj["entries"][0]["kind"] == "artifact"
    assert obj["entries"][0]["query"]["sig"] == kit.placeholder(sig)
    assert sig.encode() not in actual
    assert actual == expected


def test_preview_and_trailing_slash_tag(tmp_path: Path) -> None:
    """set-tag under the preview route and with a trailing slash is still a tag."""
    rng = random.Random(5)
    for path in ("/api/2.0/preview/mlflow/runs/set-tag",
                 "/api/2.0/mlflow/runs/set-tag/"):
        val = kit.secret(rng)
        e = kit.set_tag_entry(1, rng, "access_token", val, path=path)
        actual, expected, obj = kit.run(tmp_path, [e], name=f"c{abs(hash(path))}.jsonl")
        assert obj["entries"][0]["kind"] == "tag"
        assert obj["entries"][0]["body"]["value"] == kit.placeholder(val)
        assert actual == expected


def test_taxonomy_counts(tmp_path: Path) -> None:
    rng = random.Random(6)
    entries = [
        kit.artifact_entry(1, rng),
        kit.set_tag_entry(2, rng, "note", "plain"),
        kit.generic_entry(3, rng, path="/api/2.0/mlflow/experiments/get"),
        {"seq": 4, "method": "get", "path": "/healthz", "headers": {}},
        {"seq": 5, "method": "get", "path": "/metrics"},
    ]
    _, expected, obj = kit.run(tmp_path, entries)
    assert obj["kinds"] == {"artifact": 1, "generic": 1, "tag": 1, "unknown": 2}
    assert [e["kind"] for e in obj["entries"]] == \
        ["artifact", "tag", "generic", "unknown", "unknown"]


# --------------------------------------------------------------------------- #
# Header redaction (all kinds)
# --------------------------------------------------------------------------- #
def test_secret_headers_redacted_every_kind(tmp_path: Path) -> None:
    rng = random.Random(7)
    tok = kit.secret(rng)
    entries = [
        {"seq": 1, "method": "get", "path": "/whoami",
         "headers": {"Authorization": "Bearer " + tok, "X-Api-Key": tok,
                     "X-Mlflow-Token": tok, "User-Agent": "curl/8"}},
    ]
    actual, expected, obj = kit.run(tmp_path, entries)
    h = obj["entries"][0]["headers"]
    assert h["authorization"] == kit.placeholder("Bearer " + tok)
    assert h["x-api-key"] == kit.placeholder(tok)
    assert h["x-mlflow-token"] == kit.placeholder(tok)
    assert h["user-agent"] == "curl/8"
    assert tok.encode() not in actual
    assert actual == expected


def test_header_names_lowercased(tmp_path: Path) -> None:
    rng = random.Random(8)
    entries = [{"seq": 1, "method": "get", "path": "/x",
                "headers": {"Content-Type": "application/json", "AUTHORIZATION": kit.bearer(rng)}}]
    _, expected, obj = kit.run(tmp_path, entries)
    assert set(obj["entries"][0]["headers"]) == {"content-type", "authorization"}


# --------------------------------------------------------------------------- #
# Presigned query redaction (artifact only, full set, non-secret preserved)
# --------------------------------------------------------------------------- #
def test_all_presigned_params_redacted(tmp_path: Path) -> None:
    rng = random.Random(9)
    names = ["X-Amz-Signature", "X-Amz-Credential", "X-Amz-Security-Token",
             "X-Goog-Signature", "X-Goog-Credential", "Signature", "sig", "AWSAccessKeyId"]
    params = {n: kit.secret(rng) for n in names}
    e = kit.artifact_entry(1, rng, params=params)
    actual, expected, obj = kit.run(tmp_path, [e])
    q = obj["entries"][0]["query"]
    for n, v in params.items():
        assert q[n] == kit.placeholder(v), n
        assert v.encode() not in actual, n
    # Non-secret presigned metadata passes through untouched.
    assert q["X-Amz-Algorithm"] == "AWS4-HMAC-SHA256"
    assert q["X-Amz-Date"] == "20231114T000000Z"
    assert actual == expected


def test_presigned_not_redacted_off_artifact(tmp_path: Path) -> None:
    """The same parameter names on a non-artifact request are not treated as
    presigned secrets (they cannot appear there); only classification gates it."""
    rng = random.Random(10)
    sigval = kit.secret(rng)
    e = {"seq": 1, "method": "get", "path": "/api/2.0/mlflow/experiments/get",
         "query": {"X-Amz-Signature": sigval, "experiment_id": "3"}}
    _, expected, obj = kit.run(tmp_path, [e])
    assert obj["entries"][0]["kind"] == "generic"
    assert obj["entries"][0]["query"]["X-Amz-Signature"] == sigval
    assert obj["redactions"] == 0


# --------------------------------------------------------------------------- #
# Tag redaction (tag kind, case-insensitive substring, non-sensitive preserved)
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("key", [
    "password", "db_password", "DB_PASSWORD", "user.access_token", "AccessToken",
    "my-secret", "API_KEY", "apikey", "gcp_credential", "PRIVATE_KEY", "aws_access_key",
])
def test_sensitive_tag_keys_redacted(tmp_path: Path, key: str) -> None:
    rng = random.Random(hash(key) & 0xffff)
    val = kit.secret(rng)
    actual, expected, obj = kit.run(tmp_path, [kit.set_tag_entry(1, rng, key, val)])
    assert obj["entries"][0]["body"]["value"] == kit.placeholder(val)
    assert val.encode() not in actual
    assert actual == expected


@pytest.mark.parametrize("key", ["mlflow.source.name", "git_commit", "note", "owner", "env"])
def test_non_sensitive_tag_preserved(tmp_path: Path, key: str) -> None:
    rng = random.Random(hash(key) & 0xffff)
    e = kit.set_tag_entry(1, rng, key, "public-value")
    _, expected, obj = kit.run(tmp_path, [e])
    assert obj["entries"][0]["body"]["value"] == "public-value"
    # The Authorization header is still redacted (one redaction), the tag is not.
    assert obj["redactions"] == 1


def test_log_batch_tags_and_metrics(tmp_path: Path) -> None:
    """log-batch redacts sensitive tag values in the tags array and leaves metrics
    and params untouched."""
    rng = random.Random(11)
    tok = kit.secret(rng)
    e = {"seq": 1, "method": "post", "path": "/api/2.0/mlflow/runs/log-batch",
         "headers": {"Authorization": kit.bearer(rng)},
         "body": {"run_id": "r1",
                  "metrics": [{"key": "acc", "value": 1, "timestamp": 1700000000, "step": 0}],
                  "params": [{"key": "lr", "value": "0.01"}],
                  "tags": [{"key": "team_secret", "value": tok},
                           {"key": "git_branch", "value": "main"}]}}
    actual, expected, obj = kit.run(tmp_path, [e])
    body = obj["entries"][0]["body"]
    assert body["tags"][0]["value"] == kit.placeholder(tok)
    assert body["tags"][1]["value"] == "main"
    assert body["metrics"] == [{"key": "acc", "value": 1, "timestamp": 1700000000, "step": 0}]
    assert body["params"] == [{"key": "lr", "value": "0.01"}]
    assert tok.encode() not in actual
    assert actual == expected


# --------------------------------------------------------------------------- #
# Counts
# --------------------------------------------------------------------------- #
def test_redaction_count(tmp_path: Path) -> None:
    rng = random.Random(12)
    entries = [
        kit.generic_entry(1, rng),  # 1 (authorization)
        kit.set_tag_entry(2, rng, "password", kit.secret(rng)),  # 2 (auth + tag)
        kit.artifact_entry(3, rng, params={"X-Amz-Signature": kit.secret(rng),
                                           "X-Amz-Credential": kit.secret(rng)}),  # 2
        {"seq": 4, "method": "get", "path": "/healthz"},  # 0
    ]
    _, expected, obj = kit.run(tmp_path, entries)
    assert obj["redactions"] == 5


# --------------------------------------------------------------------------- #
# Security: no plaintext secret ever leaves the tool
# --------------------------------------------------------------------------- #
def test_no_plaintext_secret_leaks(tmp_path: Path) -> None:
    rng = random.Random(13)
    secrets = {name: kit.secret(rng) for name in
               ("auth", "amz_sig", "amz_cred", "amz_stok", "sas_sig", "tag_api", "tag_tok",
                "unk_auth")}
    entries = [
        {"seq": 1, "method": "get", "path": "/api/2.0/mlflow-artifacts/artifacts/a",
         "query": {"X-Amz-Signature": secrets["amz_sig"],
                   "X-Amz-Credential": secrets["amz_cred"],
                   "X-Amz-Security-Token": secrets["amz_stok"]}},
        {"seq": 2, "method": "get",
         "path": "/api/2.0/preview/mlflow-artifacts/artifacts/b",
         "query": {"sig": secrets["sas_sig"]}},
        {"seq": 3, "method": "post", "path": "/api/2.0/mlflow/runs/set-tag",
         "headers": {"Authorization": "Bearer " + secrets["auth"]},
         "body": {"run_id": "r", "key": "api_key", "value": secrets["tag_api"]}},
        {"seq": 4, "method": "post", "path": "/api/2.0/preview/mlflow/runs/log-batch",
         "body": {"run_id": "r", "tags": [{"key": "X-Access-Token", "value": secrets["tag_tok"]}]}},
        {"seq": 5, "method": "get", "path": "/internal/ping",
         "headers": {"Authorization": "Bearer " + secrets["unk_auth"]}},
    ]
    actual, expected, _ = kit.run(tmp_path, entries)
    for label, value in secrets.items():
        assert value.encode() not in actual, f"leaked secret: {label}"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Determinism / semantics
# --------------------------------------------------------------------------- #
def test_repeated_runs_byte_identical(tmp_path: Path) -> None:
    rng = random.Random(14)
    entries = [kit.set_tag_entry(1, rng, "secret", kit.secret(rng)),
               kit.artifact_entry(2, rng, params={"X-Amz-Signature": kit.secret(rng)})]
    cap = kit.write_capture(tmp_path / "c.jsonl", entries)
    first = kit.call_tool(cap)
    second = kit.call_tool(cap)
    assert first == second


def test_same_value_same_placeholder(tmp_path: Path) -> None:
    """Deterministic redaction: identical secret values redact identically, distinct
    values redact distinctly."""
    rng = random.Random(15)
    same = "Bearer " + kit.secret(rng)
    other = "Bearer " + kit.secret(rng)
    entries = [
        {"seq": 1, "method": "get", "path": "/a", "headers": {"Authorization": same}},
        {"seq": 2, "method": "get", "path": "/b", "headers": {"Authorization": same}},
        {"seq": 3, "method": "get", "path": "/c", "headers": {"Authorization": other}},
    ]
    _, expected, obj = kit.run(tmp_path, entries)
    p1 = obj["entries"][0]["headers"]["authorization"]
    p2 = obj["entries"][1]["headers"]["authorization"]
    p3 = obj["entries"][2]["headers"]["authorization"]
    assert p1 == p2 and p1 != p3
    assert p1.startswith("<REDACTED:") and p1.endswith(">")


def test_changing_secret_changes_output(tmp_path: Path) -> None:
    rng = random.Random(16)
    e1 = kit.set_tag_entry(1, rng, "token", "value-one")
    out1 = kit.call_tool(kit.write_capture(tmp_path / "a.jsonl", [e1]))
    e2 = kit.set_tag_entry(1, rng, "token", "value-two")
    out2 = kit.call_tool(kit.write_capture(tmp_path / "b.jsonl", [e2]))
    assert out1 != out2


# --------------------------------------------------------------------------- #
# Randomized parity + branch coverage
# --------------------------------------------------------------------------- #
def test_random_captures_match_oracle(tmp_path: Path) -> None:
    kinds_seen = set()
    for i in range(24):
        rng = random.Random(0xBEEF + i)
        entries = []
        n = rng.randint(1, 6)
        for s in range(1, n + 1):
            pick = rng.randint(0, 4)
            if pick == 0:
                entries.append(kit.generic_entry(s, rng))
            elif pick == 1:
                key = rng.choice(["password", "AccessToken", "note", "aws_secret", "env"])
                entries.append(kit.set_tag_entry(s, rng, key, kit.secret(rng)))
            elif pick == 2:
                pre = "/api/2.0/preview" if rng.random() < 0.5 else "/api/2.0"
                params = {rng.choice(["X-Amz-Signature", "X-Amz-Credential", "sig",
                                      "X-Amz-Algorithm"]): kit.secret(rng)}
                entries.append(kit.artifact_entry(
                    s, rng, path=f"{pre}/mlflow-artifacts/artifacts/o{s}", params=params))
            elif pick == 3:
                entries.append({"seq": s, "method": "get", "path": "/status",
                                "headers": {"Authorization": kit.bearer(rng)}})
            else:
                entries.append({"seq": s, "method": "post",
                                "path": "/api/2.0/mlflow/runs/log-batch",
                                "headers": {"X-Api-Key": kit.secret(rng)},
                                "body": {"run_id": "r", "tags": [
                                    {"key": "db-password", "value": kit.secret(rng)},
                                    {"key": "stage", "value": "prod"}]}})
        actual, expected, obj = kit.run(tmp_path, entries, name=f"r{i}.jsonl")
        assert actual == expected, f"parity failed at iteration {i}"
        kinds_seen.update(k for k, v in obj["kinds"].items() if v)
    assert {"artifact", "generic", "tag", "unknown"} <= kinds_seen


# --------------------------------------------------------------------------- #
# Shipped sample
# --------------------------------------------------------------------------- #
def test_shipped_sample_capture(tmp_path: Path) -> None:
    """The shipped /app/fixtures/capture.jsonl scrubs to the oracle output, with no
    plaintext bearer token or presigned signature surviving."""
    cap = APP / "fixtures" / "capture.jsonl"
    assert cap.is_file(), "shipped sample capture is missing"
    entries = kit.load_capture(cap)
    expected = kit.canon(kit.oracle(entries))
    actual = kit.call_tool(cap)
    assert actual == expected
    for leak in (b"s3cr3t-pw", b"AKIAsecretvalue", b"Zm9vYmFyc2lnbmF0dXJl",
                 b"abcdef1234567890", b"health-tok"):
        assert leak not in actual, leak
