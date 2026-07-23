"""Black-box test kit for the vaultgate Vault audit stream scrubber.

The kit never links or imports the Go tool. It synthesizes captures with freshly
minted secret values, runs the compiled binary, and compares its stdout against an
independent Python reimplementation of the scrubbing contract, byte for byte.
Because every token, credential, and secret value is minted per run, fixture-specific
or hard-coded output cannot pass.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import subprocess
from pathlib import Path

TOOL = os.environ.get("VAULTGATE_BIN", "/app/bin/vaultgate")

HMAC_KEY = b"vaultgate-audit-hmac-key-v1"
SECRET_HEADERS = {"x-vault-token", "authorization", "x-vault-wrapping-token"}
TRANSIT_KEYS = {"plaintext", "ciphertext", "key", "context"}
AUTH_NEEDLES = ("password", "secret_id", "token", "passcode", "private_key")


# --------------------------------------------------------------------------- #
# Canonical JSON + redaction primitives (mirror the contract)
# --------------------------------------------------------------------------- #
def canon(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode("utf-8")


def placeholder(value: str) -> str:
    return "hmac-sha256:" + hmac.new(HMAC_KEY, value.encode("utf-8"),
                                     hashlib.sha256).hexdigest()


def canon_path(path: str) -> str:
    p = path
    if len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    if p.startswith("kv/"):
        p = "secret/" + p[len("kv/"):]
    elif p.startswith("crypto/"):
        p = "transit/" + p[len("crypto/"):]
    return p


def classify(path: str) -> str:
    p = canon_path(path)
    if p.startswith("secret/data/") or p.startswith("secret/metadata/"):
        return "kv"
    if p.startswith("auth/"):
        return "auth"
    if p.startswith("transit/"):
        return "transit"
    if p.startswith("sys/"):
        return "sys"
    return "unknown"


def is_secret_header(name: str) -> bool:
    return name.lower() in SECRET_HEADERS


def is_transit_key(name: str) -> bool:
    return name.lower() in TRANSIT_KEYS


def is_auth_key(name: str) -> bool:
    k = name.lower()
    return any(nd in k for nd in AUTH_NEEDLES)


# --------------------------------------------------------------------------- #
# Independent oracle
# --------------------------------------------------------------------------- #
def _redact_headers(v):
    out, n = {}, 0
    if not isinstance(v, dict):
        return out, 0
    for name, raw in v.items():
        lname = name.lower()
        if not isinstance(raw, list):
            out[lname] = raw
            continue
        secret = is_secret_header(name)
        vals = []
        for el in raw:
            if secret and isinstance(el, str):
                vals.append(placeholder(el))
                n += 1
            else:
                vals.append(el)
        out[lname] = vals
    return out, n


def _redact_auth(v):
    if not isinstance(v, dict):
        return v, 0
    n = 0
    for key in ("client_token", "accessor"):
        if isinstance(v.get(key), str):
            v[key] = placeholder(v[key])
            n += 1
    return v, n


def _redact_data(v, kind: str):
    if not isinstance(v, dict):
        return v, 0
    n = 0
    if kind == "kv":
        inner = v.get("data")
        if isinstance(inner, dict):
            for k, val in inner.items():
                if isinstance(val, str):
                    inner[k] = placeholder(val)
                    n += 1
    elif kind == "transit":
        for k, val in list(v.items()):
            if isinstance(val, str) and is_transit_key(k):
                v[k] = placeholder(val)
                n += 1
    elif kind == "auth":
        for k, val in list(v.items()):
            if isinstance(val, str) and is_auth_key(k):
                v[k] = placeholder(val)
                n += 1
    return v, n


def process_event(e: dict):
    typ = e["type"].lower() if isinstance(e.get("type"), str) else ""
    path = e["path"] if isinstance(e.get("path"), str) else ""
    kind = classify(path)
    out_hdr, c1 = _redact_headers(e.get("headers"))
    out_auth, c2 = _redact_auth(json.loads(json.dumps(e.get("auth"))))
    out_data, c3 = _redact_data(json.loads(json.dumps(e.get("data"))), kind)
    out = {"id": e.get("id"), "type": typ, "path": path, "kind": kind,
           "headers": out_hdr, "auth": out_auth, "data": out_data}
    return out, c1 + c2 + c3


def oracle(entries: list) -> dict:
    kinds = {"kv": 0, "auth": 0, "transit": 0, "sys": 0, "unknown": 0}
    total = 0
    out = []
    for e in entries:
        o, c = process_event(e)
        out.append(o)
        kinds[o["kind"]] += 1
        total += c
    return {"events": out, "kinds": kinds, "redactions": total}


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


def run(tmp_path: Path, entries: list, name: str = "audit.jsonl"):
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


def vtoken(rng) -> str:
    return "hvs." + "".join(rng.choice(_ALNUM) for _ in range(20))


def kv_event(seq, rng, kv_data, path="secret/data/app/db", typ="request"):
    return {"id": seq, "type": typ, "path": path,
            "headers": {"X-Vault-Token": [vtoken(rng)]},
            "data": {"data": kv_data, "options": {"cas": 0}}}


def auth_event(seq, rng, data, path="auth/userpass/login/bob"):
    return {"id": seq, "type": "request", "path": path,
            "headers": {"X-Vault-Token": [vtoken(rng)]},
            "data": data}


def transit_event(seq, rng, data, path="transit/encrypt/orders"):
    return {"id": seq, "type": "request", "path": path,
            "headers": {"X-Vault-Token": [vtoken(rng)]},
            "data": data}


def auth_response_event(seq, rng, client_token, accessor, path="auth/approle/login"):
    return {"id": seq, "type": "response", "path": path,
            "auth": {"client_token": client_token, "accessor": accessor,
                     "policies": ["default"], "lease_duration": 3600}}
