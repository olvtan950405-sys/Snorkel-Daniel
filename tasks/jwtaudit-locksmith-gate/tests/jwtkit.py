"""Black-box test kit for the jwtaudit issuance auditor.

The kit never links or imports the Go tool. It synthesizes fresh Locksmith snapshots
(RSA and HMAC keys, issued tokens, a sealed lease store, and a lease key), runs the
compiled binary, and compares its stdout against an independent Python reimplementation
of the audit contract, byte for byte. RSA keys and signatures are minted per run with
`openssl`; HMACs and the oracle's RSA verification use only the standard library, so
fixture-specific or hard-coded output cannot pass.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

TOOL = os.environ.get("JWTAUDIT_BIN", "/app/bin/jwtaudit")
ISSUER = "https://locksmith.acme.example"

RSA_DIGESTINFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")


# --------------------------------------------------------------------------- #
# base64url + crypto primitives
# --------------------------------------------------------------------------- #
def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str):
    try:
        pad = "=" * (-len(s) % 4)
        return base64.urlsafe_b64decode(s + pad)
    except Exception:
        return None


def hs256(secret: bytes, msg: bytes) -> bytes:
    return hmac.new(secret, msg, hashlib.sha256).digest()


def _openssl(args) -> bytes:
    return subprocess.run(["openssl", *args], check=True, capture_output=True).stdout


def rsa_keygen(work: Path, kid: str):
    """Generate an RSA key pair; return (priv_path, n_b64url, e_b64url, n_int, e_int)."""
    priv = work / f"{kid}.pem"
    _openssl(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
              "-out", str(priv)])
    mod = _openssl(["rsa", "-in", str(priv), "-noout", "-modulus"]).decode()
    hex_n = mod.strip().split("Modulus=", 1)[1]
    n = bytes.fromhex(hex_n)
    e = (65537).to_bytes(3, "big")
    return priv, b64url(n), b64url(e), int.from_bytes(n, "big"), 65537


def rs256_sign(priv: Path, work: Path, signing_input: bytes) -> bytes:
    msg = work / "si.bin"
    sig = work / "si.sig"
    msg.write_bytes(signing_input)
    _openssl(["dgst", "-sha256", "-sign", str(priv), "-out", str(sig), str(msg)])
    return sig.read_bytes()


def rsa_verify_pkcs1_sha256(n: int, e: int, msg: bytes, sig: bytes) -> bool:
    """Pure-Python RSASSA-PKCS1-v1_5 / SHA-256 verification (public key only)."""
    if n <= 0 or not sig:
        return False
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    s = int.from_bytes(sig, "big")
    if s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    t = RSA_DIGESTINFO_SHA256 + hashlib.sha256(msg).digest()
    ps_len = k - 3 - len(t)
    if ps_len < 8:
        return False
    expected = b"\x00\x01" + b"\xff" * ps_len + b"\x00" + t
    return hmac.compare_digest(em, expected)


# --------------------------------------------------------------------------- #
# Snapshot builder
# --------------------------------------------------------------------------- #
def seg(obj: dict) -> str:
    # Compact, but keys stay in insertion order (deliberately not Go-canonical, so a
    # verifier that re-serializes the claims computes the wrong signing input).
    return b64url(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


class Snapshot:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.keystore = self.root / "keystore"
        self.tokens = self.root / "tokens"
        self.work = self.root / "work"
        for d in (self.keystore, self.tokens, self.work):
            d.mkdir(parents=True, exist_ok=True)
        self.jwks_path = self.root / "jwks.json"
        self.leases_path = self.root / "leases"
        self.lease_key_path = self.keystore / "lease.key"
        self.lease_key = os.urandom(32)
        self.lease_key_path.write_bytes(self.lease_key)

        self._jwks: list[dict] = []
        self.rsa: dict[str, dict] = {}   # kid -> {priv,n_b64,e_b64,n_int,e_int}
        self.hmac_secret: dict[str, bytes] = {}
        self._lease_lines: list[str] = ["# sealed lease store\n"]

    # --- keys ---------------------------------------------------------------
    def add_rsa_key(self, kid: str, status: str = "active") -> None:
        priv, n_b64, e_b64, n_int, e_int = rsa_keygen(self.work, kid)
        self.rsa[kid] = dict(priv=priv, n_b64=n_b64, e_b64=e_b64, n_int=n_int, e_int=e_int)
        self._jwks.append({"kid": kid, "kty": "RSA", "alg": "RS256",
                           "status": status, "n": n_b64, "e": e_b64})

    def add_hmac_key(self, kid: str, status: str = "active", secret: bytes | None = None) -> None:
        secret = secret or os.urandom(32)
        self.hmac_secret[kid] = secret
        self._jwks.append({"kid": kid, "kty": "oct", "alg": "HS256",
                           "status": status, "k": b64url(secret)})

    def add_raw_jwk(self, entry: dict) -> None:
        self._jwks.append(entry)

    # --- tokens -------------------------------------------------------------
    def sign_rs256(self, kid: str, signing_input: bytes) -> bytes:
        return rs256_sign(self.rsa[kid]["priv"], self.work, signing_input)

    def add_token(self, tid: str, *, kid: str, sub: str, jti: str, exp: int,
                  iss: str = ISSUER, nbf: int | None = None, header_alg: str | None = None,
                  sign: str = "auto", raw: str | None = None) -> None:
        """Write a token file.

        header_alg overrides the header's declared alg (defaults to the key's alg).
        sign selects how the signature is actually produced:
          'auto'      -> RS256 for an RSA kid, HS256 for an HMAC kid
          'rs256'     -> RS256 with the RSA private key `kid`
          'hs256'     -> HS256 with the HMAC secret of `kid`
          'confuse'   -> HMAC keyed by the RSA key's published modulus (alg confusion)
          'none'      -> a dummy non-empty signature segment (alg=none forgery)
          'garbage'   -> random bytes (will not verify)
        raw, if given, is written verbatim and everything else is ignored.
        """
        if raw is not None:
            (self.tokens / tid).write_text(raw)
            return

        key_alg = "RS256" if kid in self.rsa else "HS256"
        halg = header_alg or (sign.upper() if sign in ("rs256", "hs256")
                              else ("none" if sign == "none" else key_alg))
        if sign == "confuse":
            halg = header_alg or "HS256"
        header = {"alg": halg, "kid": kid}
        payload = {"iss": iss, "sub": sub, "jti": jti, "exp": exp}
        if nbf is not None:
            payload["nbf"] = nbf
        hseg, pseg = seg(header), seg(payload)
        signing_input = (hseg + "." + pseg).encode("ascii")

        mode = sign
        if mode == "auto":
            mode = "rs256" if kid in self.rsa else "hs256"
        if mode == "rs256":
            sig = self.sign_rs256(kid, signing_input)
        elif mode == "hs256":
            sig = hs256(self.hmac_secret[kid], signing_input)
        elif mode == "confuse":
            sig = hs256(self.rsa[kid]["n_b64"].encode("ascii"), signing_input)
        elif mode == "none":
            sig = b"unsigned"
        elif mode == "garbage":
            sig = os.urandom(32)
        else:
            raise ValueError(mode)
        (self.tokens / tid).write_text(hseg + "." + pseg + "." + b64url(sig) + "\n")

    # --- leases -------------------------------------------------------------
    def add_lease(self, jti: str, sub: str, not_after: int, *, key: bytes | None = None,
                  mac: str | None = None) -> None:
        if mac is None:
            k = self.lease_key if key is None else key
            mac = b64url(hs256(k, f"lease {jti} {sub} {not_after}".encode("ascii")))
        self._lease_lines.append(f"lease {jti} {sub} {not_after} {mac}\n")

    def add_lease_raw(self, line: str) -> None:
        self._lease_lines.append(line if line.endswith("\n") else line + "\n")

    # --- commit / run -------------------------------------------------------
    def commit(self) -> "Snapshot":
        self.jwks_path.write_text(json.dumps({"keys": self._jwks}, indent=2) + "\n")
        self.leases_path.write_text("".join(self._lease_lines))
        return self

    def env(self, issuer: str = ISSUER, now: int = 0) -> dict:
        e = os.environ.copy()
        e["JWKS_PATH"] = str(self.jwks_path)
        e["TOKENS_DIR"] = str(self.tokens)
        e["LEASES_PATH"] = str(self.leases_path)
        e["LEASE_KEY"] = str(self.lease_key_path)
        e["AUDIT_ISSUER"] = issuer
        e["AUDIT_NOW"] = str(now)
        return e

    def run(self, issuer: str = ISSUER, now: int = 0) -> bytes:
        r = subprocess.run([TOOL], capture_output=True, env=self.env(issuer, now), timeout=30)
        assert r.returncode == 0, f"tool exited {r.returncode}: {r.stderr.decode(errors='replace')}"
        return r.stdout


# --------------------------------------------------------------------------- #
# Independent oracle
# --------------------------------------------------------------------------- #
def canon(obj) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def load_jwks(path: Path) -> dict:
    keys: dict = {}
    try:
        data = json.loads(Path(path).read_text())
    except Exception:
        return keys
    for r in data.get("keys", []):
        kid = r.get("kid")
        if not isinstance(kid, str) or kid == "" or kid in keys:
            continue
        status = "retired" if r.get("status") == "retired" else "active"
        kty, alg = r.get("kty"), r.get("alg")
        if kty == "RSA" and alg == "RS256":
            nb, eb = b64url_decode(r.get("n", "")), b64url_decode(r.get("e", ""))
            if nb is None or eb is None or len(eb) == 0:
                continue
            keys[kid] = {"alg": "RS256", "status": status,
                         "n": int.from_bytes(nb, "big"), "e": int.from_bytes(eb, "big"),
                         "nraw": r.get("n", "")}
        elif kty == "oct" and alg == "HS256":
            kb = b64url_decode(r.get("k", ""))
            if kb is None:
                continue
            keys[kid] = {"alg": "HS256", "status": status, "secret": kb}
    return keys


def parse_token(raw: str):
    raw = raw.strip()
    parts = raw.split(".")
    if len(parts) != 3 or "" in parts:
        return None
    hseg, pseg, sseg = parts
    hb, pb, sb = b64url_decode(hseg), b64url_decode(pseg), b64url_decode(sseg)
    if hb is None or pb is None or sb is None:
        return None
    try:
        hdr, pay = json.loads(hb), json.loads(pb)
    except Exception:
        return None
    if not isinstance(hdr, dict) or not isinstance(pay, dict):
        return None
    alg, kid = hdr.get("alg"), hdr.get("kid")
    if not isinstance(alg, str) or not isinstance(kid, str):
        return None
    iss, sub, jti, exp = pay.get("iss"), pay.get("sub"), pay.get("jti"), pay.get("exp")
    if not (isinstance(iss, str) and isinstance(sub, str) and isinstance(jti, str)):
        return None
    if not _is_int(exp):
        return None
    nbf = None
    if "nbf" in pay:
        if not _is_int(pay["nbf"]):
            return None
        nbf = pay["nbf"]
    return SimpleNamespace(hseg=hseg, pseg=pseg, sseg=sseg, alg=alg, kid=kid,
                           iss=iss, sub=sub, jti=jti, exp=exp, nbf=nbf)


def signing_input(t) -> bytes:
    return (t.hseg + "." + t.pseg).encode("ascii")


def verify(key: dict, t) -> bool:
    sig = b64url_decode(t.sseg)
    if sig is None:
        return False
    if key["alg"] == "RS256":
        return rsa_verify_pkcs1_sha256(key["n"], key["e"], signing_input(t), sig)
    if key["alg"] == "HS256":
        return hmac.compare_digest(hs256(key["secret"], signing_input(t)), sig)
    return False


def load_leases(path: Path):
    out = []
    try:
        text = Path(path).read_text()
    except Exception:
        return out
    for line in text.split("\n"):
        s = line.strip()
        if s == "" or s.startswith("#"):
            continue
        f = s.split()
        if len(f) != 5 or f[0] != "lease":
            continue
        if not (f[3].isdigit()):
            continue
        out.append({"jti": f[1], "subject": f[2], "not_after": int(f[3]), "mac": f[4]})
    return out


def lease_authentic(lease_key: bytes, rec: dict) -> bool:
    want = b64url_decode(rec["mac"])
    if want is None:
        return False
    msg = f"lease {rec['jti']} {rec['subject']} {rec['not_after']}".encode("ascii")
    return hmac.compare_digest(hs256(lease_key, msg), want)


def lease_status(t, lease_key: bytes, leases) -> str:
    candidates = [l for l in leases if l["jti"] == t.jti]
    if not candidates:
        return "no_lease"
    authentic = next((l for l in candidates if lease_authentic(lease_key, l)), None)
    if authentic is None:
        return "lease_forged"
    if authentic["subject"] == t.sub and authentic["not_after"] == t.exp:
        return "active"
    return "lease_mismatch"


def classify(raw: str, keys, issuer, now, lease_key, leases) -> dict:
    t = parse_token(raw)
    if t is None:
        return {"jti": "", "kid": "", "subject": "", "status": "malformed"}
    r = {"jti": t.jti, "kid": t.kid, "subject": t.sub}
    key = keys.get(t.kid)
    if key is None:
        r["status"] = "unknown_kid"
        return r
    if key["status"] == "retired":
        r["status"] = "key_retired"
        return r
    if not verify(key, t):
        r["status"] = "bad_signature"
        return r
    if t.iss != issuer:
        r["status"] = "wrong_issuer"
        return r
    if t.exp <= now or (t.nbf is not None and t.nbf > now):
        r["status"] = "expired"
        return r
    r["status"] = lease_status(t, lease_key, leases)
    return r


def oracle(snap: Snapshot, issuer: str = ISSUER, now: int = 0) -> dict:
    keys = load_jwks(snap.jwks_path)
    try:
        lease_key = snap.lease_key_path.read_bytes()
    except Exception:
        lease_key = b""
    leases = load_leases(snap.leases_path)

    names = sorted(p.name for p in snap.tokens.iterdir()
                   if p.is_file() and p.name.endswith(".jwt"))
    tokens = []
    for name in names:
        res = classify((snap.tokens / name).read_text(), keys, issuer, now, lease_key, leases)
        res["id"] = name
        tokens.append(res)

    active_jti = {r["jti"] for r in tokens if r["status"] == "active"}
    orphans = sorted({l["jti"] for l in leases
                      if lease_authentic(lease_key, l) and l["jti"] not in active_jti})
    summary: dict = {}
    for r in tokens:
        summary[r["status"]] = summary.get(r["status"], 0) + 1
    ok = (not orphans) and all(r["status"] == "active" for r in tokens)

    return {"issuer": issuer, "now": now, "ok": ok, "orphan_leases": orphans,
            "summary": summary, "tokens": tokens}


def run_and_expect(snap: Snapshot, issuer: str = ISSUER, now: int = 0):
    expected = oracle(snap, issuer, now)
    actual = snap.run(issuer, now)
    return actual, canon(expected), expected
