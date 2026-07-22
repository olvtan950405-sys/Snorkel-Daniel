"""Black-box test kit for the mlgate MLflow request scrubber.

The kit never links or imports the Go tool. It synthesizes captures with freshly
minted secret values, runs the compiled binary, and compares its stdout against an
independent Python reimplementation of the scrubbing contract, byte for byte.
Because every token, signature, and tag value is minted per run, fixture-specific
or hard-coded output cannot pass.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

TOOL = os.environ.get("MLGATE_BIN", "/app/bin/mlgate")

SECRET_HEADERS = {"authorization", "x-api-key", "x-mlflow-token"}
SECRET_QUERY = {
    "x-amz-signature", "x-amz-credential", "x-amz-security-token",
    "x-goog-signature", "x-goog-credential", "signature", "sig", "awsaccesskeyid",
}
TAG_NEEDLES = ("token", "secret", "password", "passwd", "credential",
               "apikey", "api_key", "access_key", "private_key")


# --------------------------------------------------------------------------- #
# Canonical JSON + redaction primitives (mirror the contract)
# --------------------------------------------------------------------------- #
def canon(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode("utf-8")


def placeholder(value: str) -> str:
    return "<REDACTED:" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:12] + ">"


def canon_path(path: str) -> str:
    p = path
    if len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    if p.startswith("/api/2.0/preview/mlflow-artifacts"):
        p = "/api/2.0/mlflow-artifacts" + p[len("/api/2.0/preview/mlflow-artifacts"):]
    elif p.startswith("/api/2.0/preview/mlflow"):
        p = "/api/2.0/mlflow" + p[len("/api/2.0/preview/mlflow"):]
    return p


def classify(path: str) -> str:
    p = canon_path(path)
    if p.startswith("/api/2.0/mlflow-artifacts/"):
        return "artifact"
    if p in ("/api/2.0/mlflow/runs/set-tag", "/api/2.0/mlflow/runs/log-batch"):
        return "tag"
    if p.startswith("/api/2.0/mlflow/"):
        return "generic"
    return "unknown"


def is_secret_header(name: str) -> bool:
    return name.lower() in SECRET_HEADERS


def is_secret_query(name: str) -> bool:
    return name.lower() in SECRET_QUERY


def is_sensitive_tag_key(key: str) -> bool:
    k = key.lower()
    return any(n in k for n in TAG_NEEDLES)


# --------------------------------------------------------------------------- #
# Independent oracle
# --------------------------------------------------------------------------- #
def _str_map(v) -> dict:
    out = {}
    if isinstance(v, dict):
        for k, val in v.items():
            if isinstance(val, str):
                out[k] = val
    return out


def _redact_headers(h: dict):
    out, n = {}, 0
    for name, val in h.items():
        if is_secret_header(name):
            out[name.lower()] = placeholder(val)
            n += 1
        else:
            out[name.lower()] = val
    return out, n


def _redact_query(q: dict, kind: str):
    out, n = {}, 0
    for name, val in q.items():
        if kind == "artifact" and is_secret_query(name):
            out[name] = placeholder(val)
            n += 1
        else:
            out[name] = val
    return out, n


def _redact_tag(tag: dict) -> bool:
    if not isinstance(tag.get("key"), str) or not isinstance(tag.get("value"), str):
        return False
    if is_sensitive_tag_key(tag["key"]):
        tag["value"] = placeholder(tag["value"])
        return True
    return False


def _redact_body(body, kind: str):
    if kind != "tag" or not isinstance(body, dict):
        return body, 0
    n = 0
    if isinstance(body.get("tags"), list):
        for t in body["tags"]:
            if isinstance(t, dict) and _redact_tag(t):
                n += 1
    elif "key" in body:
        if _redact_tag(body):
            n += 1
    return body, n


def process_entry(e: dict):
    method = e["method"].upper() if isinstance(e.get("method"), str) else ""
    path = e["path"] if isinstance(e.get("path"), str) else ""
    kind = classify(path)
    out_hdr, c1 = _redact_headers(_str_map(e.get("headers")))
    out_qry, c2 = _redact_query(_str_map(e.get("query")), kind)
    out_body, c3 = _redact_body(json.loads(json.dumps(e.get("body"))), kind)
    out = {"seq": e.get("seq"), "method": method, "path": path, "kind": kind,
           "headers": out_hdr, "query": out_qry, "body": out_body}
    return out, c1 + c2 + c3


def oracle(entries: list) -> dict:
    kinds = {"artifact": 0, "generic": 0, "tag": 0, "unknown": 0}
    total = 0
    out = []
    for e in entries:
        o, c = process_entry(e)
        out.append(o)
        kinds[o["kind"]] += 1
        total += c
    return {"entries": out, "kinds": kinds, "redactions": total}


# --------------------------------------------------------------------------- #
# Fixtures + driving the compiled tool
# --------------------------------------------------------------------------- #
def write_capture(path: Path, entries: list) -> Path:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for e in entries:
            f.write(json.dumps(e, ensure_ascii=False) + "\n")
    return path


def load_capture(path: Path) -> list:
    entries = []
    for line in path.read_text(encoding="utf-8").split("\n"):
        line = line.strip()
        if line:
            entries.append(json.loads(line))
    return entries


def call_tool(capture: Path) -> bytes:
    r = subprocess.run([TOOL, str(capture)], capture_output=True, timeout=30)
    assert r.returncode == 0, f"tool exited {r.returncode}: {r.stderr.decode(errors='replace')}"
    return r.stdout


def run(tmp_path: Path, entries: list, name: str = "capture.jsonl"):
    """Write a capture, run the tool, and return (actual, expected_bytes, obj)."""
    cap = write_capture(tmp_path / name, entries)
    expected = oracle(entries)
    actual = call_tool(cap)
    return actual, canon(expected), expected


# --------------------------------------------------------------------------- #
# Secret + entry builders
# --------------------------------------------------------------------------- #
_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def secret(rng, n: int = 24) -> str:
    """A fresh, unique-per-call printable-ASCII secret with no JSON metacharacters."""
    return "SEC-" + "".join(rng.choice(_ALNUM) for _ in range(n))


def bearer(rng) -> str:
    return "Bearer " + secret(rng)


def generic_entry(seq, rng, path="/api/2.0/mlflow/runs/create"):
    return {"seq": seq, "method": "post", "path": path,
            "headers": {"Authorization": bearer(rng), "Content-Type": "application/json"},
            "body": {"experiment_id": "7", "start_time": 1700000000}}


def set_tag_entry(seq, rng, key, value, path="/api/2.0/mlflow/runs/set-tag"):
    return {"seq": seq, "method": "post", "path": path,
            "headers": {"Authorization": bearer(rng)},
            "body": {"run_id": "run-" + str(seq), "key": key, "value": value}}


def artifact_entry(seq, rng, path="/api/2.0/mlflow-artifacts/artifacts/m/model.pkl",
                   params=None):
    q = {"X-Amz-Algorithm": "AWS4-HMAC-SHA256", "X-Amz-Date": "20231114T000000Z",
         "X-Amz-SignedHeaders": "host"}
    if params:
        q.update(params)
    return {"seq": seq, "method": "get", "path": path, "query": q}
