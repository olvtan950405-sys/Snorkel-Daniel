"""Black-box test kit for the deploygate authorization gate.

The kit never includes or imports the PHP tool. For each case it synthesizes a fresh
SQLite database (a key ring, a deploy policy, and an empty nonce ledger) and a webhook
request, runs `php /app/bin/deploygate.php <request>`, and compares its stdout against an
independent Python reimplementation of the contract, byte for byte. HMAC secrets are
minted per case, so fixture-specific or hard-coded output cannot pass.

The nonce ledger is stateful: the kit tracks the "already authorized" set in Python
(never reading it back from the database the tool just mutated), so a tool that fails to
record a nonce is caught when a replay is expected to be rejected but is not.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import subprocess
from pathlib import Path

ENTRY = os.environ.get("DEPLOYGATE_ENTRY", "/app/bin/deploygate.php")
PHP = os.environ.get("PHP_BIN", "php")
DEFAULT_WINDOW = 300


# --------------------------------------------------------------------------- #
# Contract primitives (independent reimplementation)
# --------------------------------------------------------------------------- #
def fingerprint(composer_lock) -> str:
    """Sorted 'name@version' identities from packages + packages-dev, each + '\\n', SHA-256."""
    lines = []
    for key in ("packages", "packages-dev"):
        arr = composer_lock.get(key, []) if isinstance(composer_lock, dict) else []
        if not isinstance(arr, list):
            continue
        for entry in arr:
            lines.append(f"{entry['name']}@{entry['version']}")
    lines.sort()
    content = "".join(line + "\n" for line in lines)
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def canonical(req: dict, fp: str) -> bytes:
    return ("deploygate-authorize-v1\n"
            + f"{req['method']}\n"
            + f"{req['path']}\n"
            + f"{req['key_id']}\n"
            + f"{req['timestamp']}\n"
            + f"{req['nonce']}\n"
            + f"{fp}\n").encode("ascii")


def hmac_hex(secret: bytes, msg: bytes) -> str:
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def canon_report(obj: dict) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


# --------------------------------------------------------------------------- #
# Request well-formedness (mirrors src/Request.php)
# --------------------------------------------------------------------------- #
def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _nonempty_str(m, k) -> bool:
    return isinstance(m, dict) and isinstance(m.get(k), str) and m.get(k) != ""


def _valid_lock(lock) -> bool:
    if not isinstance(lock, dict):
        return False
    for key in ("packages", "packages-dev"):
        if key not in lock:
            continue
        arr = lock[key]
        if not isinstance(arr, list):
            return False
        for entry in arr:
            if not isinstance(entry, dict):
                return False
            if not _nonempty_str(entry, "name") or not _nonempty_str(entry, "version"):
                return False
    return True


def well_formed(req) -> bool:
    if not isinstance(req, dict):
        return False
    if not _nonempty_str(req, "method"):
        return False
    if not _nonempty_str(req, "path"):
        return False
    if not _nonempty_str(req, "key_id"):
        return False
    if "timestamp" not in req or not _is_int(req["timestamp"]):
        return False
    if not _nonempty_str(req, "nonce"):
        return False
    if not _nonempty_str(req, "signature"):
        return False
    if "composer_lock" not in req or not _valid_lock(req["composer_lock"]):
        return False
    return True


# --------------------------------------------------------------------------- #
# Scenario: builds the SQLite fixture + drives the tool + independent oracle
# --------------------------------------------------------------------------- #
class Key:
    def __init__(self, secret: bytes, status: str):
        self.secret = secret
        self.status = status


class Scenario:
    def __init__(self, root: Path, *, window: int = DEFAULT_WINDOW):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.db_path = self.root / "deploygate.db"
        self.window = window
        self._keys: dict[str, Key] = {}          # first inserted wins (smallest rowid)
        self._key_order: list[tuple[str, Key]] = []
        self._policy_fp: str | None = None
        self._consumed: set[tuple[str, str]] = set()
        self._req_seq = 0
        self._committed = False

    # --- fixture construction ----------------------------------------------
    def add_key(self, key_id: str, *, secret: bytes | None = None, status: str = "active") -> bytes:
        if secret is None:
            # Distinct per key and per scenario path, but deterministic (no RNG).
            seed = f"{self.root}|{key_id}|{len(self._key_order)}".encode("utf-8")
            secret = hashlib.sha256(seed).digest()
        k = Key(secret, status)
        self._key_order.append((key_id, k))
        if key_id not in self._keys:
            self._keys[key_id] = k
        return secret

    def set_policy(self, composer_lock) -> str:
        fp = fingerprint(composer_lock)
        self._policy_fp = fp
        return fp

    def set_policy_fp(self, fp: str) -> None:
        self._policy_fp = fp

    def commit(self) -> "Scenario":
        con = sqlite3.connect(str(self.db_path))
        con.execute("CREATE TABLE keys (key_id TEXT NOT NULL, secret_b64 TEXT NOT NULL, status TEXT NOT NULL)")
        con.execute("CREATE TABLE policy (fingerprint TEXT NOT NULL, active INTEGER NOT NULL)")
        con.execute("CREATE TABLE nonces (key_id TEXT NOT NULL, nonce TEXT NOT NULL, PRIMARY KEY (key_id, nonce))")
        for key_id, k in self._key_order:
            con.execute("INSERT INTO keys (key_id, secret_b64, status) VALUES (?, ?, ?)",
                        (key_id, base64.b64encode(k.secret).decode("ascii"), k.status))
        if self._policy_fp is not None:
            con.execute("INSERT INTO policy (fingerprint, active) VALUES (?, 1)", (self._policy_fp,))
        con.commit()
        con.close()
        self._committed = True
        return self

    # --- request helpers ----------------------------------------------------
    def signed_request(self, *, key_id: str, composer_lock, timestamp: int, nonce: str,
                       method: str = "POST", path: str = "/v1/deploy/authorize",
                       sign_key: str | None = None, sign_lock=None) -> dict:
        """A request signed by `sign_key` (default: key_id) over `sign_lock` (default: the
        submitted composer_lock). Passing a different sign_lock or sign_key forges the
        signature binding, which a correct tool must reject."""
        req = {"method": method, "path": path, "key_id": key_id,
               "timestamp": timestamp, "nonce": nonce, "composer_lock": composer_lock}
        skey = sign_key if sign_key is not None else key_id
        slock = sign_lock if sign_lock is not None else composer_lock
        secret = self._signing_secret(skey)
        req["signature"] = hmac_hex(secret, canonical(req, fingerprint(slock)))
        return req

    def _signing_secret(self, key_id: str) -> bytes:
        # The most-recently added secret for this id (lets a test sign with a key that is
        # not the ring's first-wins entry).
        for kid, k in reversed(self._key_order):
            if kid == key_id:
                return k.secret
        raise KeyError(f"no signing secret for {key_id}")

    # --- oracle -------------------------------------------------------------
    def _decide(self, req, now: int) -> dict:
        key_echo = req["key_id"] if isinstance(req, dict) and isinstance(req.get("key_id"), str) else ""
        if not well_formed(req):
            return {"authorized": False, "fingerprint": "", "key_id": key_echo, "status": "malformed"}
        fp = fingerprint(req["composer_lock"])
        key = self._keys.get(req["key_id"])
        if key is None:
            return self._res(key_echo, fp, "unknown_key")
        if key.status != "active":
            return self._res(key_echo, fp, "revoked_key")
        if abs(now - req["timestamp"]) > self.window:
            return self._res(key_echo, fp, "stale_timestamp")
        expected = hmac_hex(key.secret, canonical(req, fp))
        if req["signature"] != expected:
            return self._res(key_echo, fp, "bad_signature")
        if self._policy_fp is None or fp != self._policy_fp:
            return self._res(key_echo, fp, "policy_mismatch")
        if (req["key_id"], req["nonce"]) in self._consumed:
            return self._res(key_echo, fp, "replayed")
        return self._res(key_echo, fp, "authorized")

    @staticmethod
    def _res(key_id: str, fp: str, status: str) -> dict:
        return {"authorized": status == "authorized", "fingerprint": fp,
                "key_id": key_id, "status": status}

    # --- run ----------------------------------------------------------------
    def _write_request(self, req) -> Path:
        self._req_seq += 1
        p = self.root / f"req-{self._req_seq}.json"
        p.write_text(json.dumps(req, indent=2) + "\n", encoding="utf-8")
        return p

    def _env(self, now: int) -> dict:
        e = os.environ.copy()
        e["DEPLOYGATE_DB"] = str(self.db_path)
        e["DEPLOYGATE_NOW"] = str(now)
        e["DEPLOYGATE_WINDOW_SEC"] = str(self.window)
        return e

    def run(self, req, now: int) -> bytes:
        assert self._committed, "call commit() before run()"
        reqfile = self._write_request(req)
        r = subprocess.run([PHP, ENTRY, str(reqfile)], capture_output=True,
                           env=self._env(now), timeout=60)
        assert r.returncode == 0, f"tool exited {r.returncode}: {r.stderr.decode(errors='replace')}"
        return r.stdout

    def run_and_expect(self, req, now: int):
        """Compute the expected decision from the current Python model, run the tool, then
        advance the model if a correct tool would have consumed the nonce."""
        exp_obj = self._decide(req, now)
        expected = canon_report(exp_obj)
        actual = self.run(req, now)
        if exp_obj["status"] == "authorized" and isinstance(req, dict):
            self._consumed.add((req["key_id"], req["nonce"]))
        return actual, expected, json.loads(actual)


# --------------------------------------------------------------------------- #
# Convenience fixtures
# --------------------------------------------------------------------------- #
def sample_lock(*, mono="3.5.0", psr="3.0.0", phpunit="11.0.0") -> dict:
    """A composer.lock carrying volatile metadata (source/dist/time) that must not affect
    the fingerprint."""
    return {
        "_readme": ["This file is @generated automatically"],
        "content-hash": "0123456789abcdef",
        "packages": [
            {"name": "monolog/monolog", "version": mono,
             "source": {"type": "git", "reference": "aaaa"}, "time": "2024-01-01T00:00:00+00:00"},
            {"name": "psr/log", "version": psr,
             "dist": {"type": "zip", "shasum": "bbbb"}},
        ],
        "packages-dev": [
            {"name": "phpunit/phpunit", "version": phpunit},
        ],
    }
