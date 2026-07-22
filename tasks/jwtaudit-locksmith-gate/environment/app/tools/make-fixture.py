#!/usr/bin/env python3
"""Build the shipped default fixture under /app/data.

Constructs a small, internally consistent Locksmith snapshot: a published key set
(one RSA verification key and one HMAC key), two issued tokens that should both audit
as active, the sealed lease records that back them, and the lease key. RSA key
generation and RS256 signing are delegated to `openssl`; everything else uses the
Python standard library. Nothing is fetched from the network and no Go compiler is
required.
"""

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile

ISSUER = "https://locksmith.acme.example"
EXP = 4102444800  # far future, so the sample never expires under AUDIT_NOW=0


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def openssl(args, **kw):
    return subprocess.run(["openssl", *args], check=True, capture_output=True, **kw)


def rsa_keypair(work):
    priv = os.path.join(work, "rsa.pem")
    openssl(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
             "-out", priv])
    mod = openssl(["rsa", "-in", priv, "-noout", "-modulus"]).stdout.decode()
    hex_n = mod.strip().split("Modulus=", 1)[1]
    n = bytes.fromhex(hex_n)
    return priv, b64url(n), b64url((65537).to_bytes(3, "big"))


def rs256_sign(priv, signing_input: bytes, work) -> str:
    msg = os.path.join(work, "msg.bin")
    sig = os.path.join(work, "sig.bin")
    with open(msg, "wb") as fh:
        fh.write(signing_input)
    openssl(["dgst", "-sha256", "-sign", priv, "-out", sig, msg])
    with open(sig, "rb") as fh:
        return b64url(fh.read())


def segment(obj: dict) -> str:
    return b64url(json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def main() -> int:
    data = sys.argv[1] if len(sys.argv) > 1 else "/app/data"
    keystore = os.path.join(data, "keystore")
    tokens = os.path.join(data, "tokens")
    os.makedirs(keystore, exist_ok=True)
    os.makedirs(tokens, exist_ok=True)

    lease_key = os.urandom(32)
    with open(os.path.join(keystore, "lease.key"), "wb") as fh:
        fh.write(lease_key)

    work = tempfile.mkdtemp()
    priv, n_b64, e_b64 = rsa_keypair(work)
    hmac_secret = os.urandom(32)

    jwks = {"keys": [
        {"kid": "rsa-2026", "kty": "RSA", "alg": "RS256", "status": "active",
         "n": n_b64, "e": e_b64},
        {"kid": "hmac-2026", "kty": "oct", "alg": "HS256", "status": "active",
         "k": b64url(hmac_secret)},
        {"kid": "rsa-2024", "kty": "RSA", "alg": "RS256", "status": "retired",
         "n": n_b64, "e": e_b64},
    ]}
    with open(os.path.join(data, "jwks.json"), "w") as fh:
        json.dump(jwks, fh, indent=2)
        fh.write("\n")

    issued = []  # (id, kid, subject, jti, alg)
    plans = [
        ("req-rsa.jwt", "rsa-2026", "svc-billing", "lease-a1", "RS256"),
        ("req-hmac.jwt", "hmac-2026", "svc-metrics", "lease-b2", "HS256"),
    ]
    for tid, kid, sub, jti, alg in plans:
        header = {"alg": alg, "kid": kid}
        payload = {"iss": ISSUER, "sub": sub, "jti": jti, "exp": EXP}
        signing_input = (segment(header) + "." + segment(payload)).encode("ascii")
        if alg == "RS256":
            sig = rs256_sign(priv, signing_input, work)
        else:
            sig = b64url(hmac.new(hmac_secret, signing_input, hashlib.sha256).digest())
        with open(os.path.join(tokens, tid), "w") as fh:
            fh.write(signing_input.decode("ascii") + "." + sig + "\n")
        issued.append((sub, jti))

    lines = ["# sealed lease store\n"]
    for sub, jti in issued:
        msg = f"lease {jti} {sub} {EXP}".encode("ascii")
        mac = b64url(hmac.new(lease_key, msg, hashlib.sha256).digest())
        lines.append(f"lease {jti} {sub} {EXP} {mac}\n")
    with open(os.path.join(data, "leases"), "w") as fh:
        fh.writelines(lines)

    print(f"sample fixture built under {data}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
