"""Black-box test kit for the oci-trust release admission trust worker.

The kit never includes or imports the Node worker. For each case it synthesizes a fresh
trusted key ring and an incident case, runs `node /app/bin/oci-trust.js <case> <graph>`,
and compares the tool's stdout and the graph it writes against an independent Python
reimplementation of the contract, byte for byte. Ed25519 signing keys are minted per case
(deterministically, no RNG), so fixture-specific or hard-coded output cannot pass.

Ed25519 is implemented here from the RFC 8032 reference so the kit has no third-party
crypto dependency; it interoperates with the Node standard-library Ed25519 the worker uses.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

ENTRY = os.environ.get("OCI_TRUST_ENTRY", "/app/bin/oci-trust.js")
NODE = os.environ.get("NODE_BIN", "node")
REQUIRED_HOOKS = ("pre-receive", "update")


# --------------------------------------------------------------------------- #
# Ed25519 (RFC 8032 reference implementation)
# --------------------------------------------------------------------------- #
_p = 2 ** 255 - 19
_q = 2 ** 252 + 27742317777372353535851937790883648493


def _sha512(s: bytes) -> bytes:
    return hashlib.sha512(s).digest()


def _modp_inv(x: int) -> int:
    return pow(x, _p - 2, _p)


_d = -121665 * _modp_inv(121666) % _p
_modp_sqrt_m1 = pow(2, (_p - 1) // 4, _p)


def _sha512_modq(s: bytes) -> int:
    return int.from_bytes(_sha512(s), "little") % _q


def _point_add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % _p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % _p
    C = 2 * P[3] * Q[3] * _d % _p
    D = 2 * P[2] * Q[2] % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F, G * H, F * G, E * H)


def _point_mul(s: int, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _point_add(Q, P)
        P = _point_add(P, P)
        s >>= 1
    return Q


def _point_equal(P, Q) -> bool:
    if (P[0] * Q[2] - Q[0] * P[2]) % _p != 0:
        return False
    if (P[1] * Q[2] - Q[1] * P[2]) % _p != 0:
        return False
    return True


def _recover_x(y: int, sign: int):
    if y >= _p:
        return None
    x2 = (y * y - 1) * _modp_inv(_d * y * y + 1) % _p
    if x2 == 0:
        if sign:
            return None
        return 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p != 0:
        x = x * _modp_sqrt_m1 % _p
    if (x * x - x2) % _p != 0:
        return None
    if (x & 1) != sign:
        x = _p - x
    return x


_g_y = 4 * _modp_inv(5) % _p
_g_x = _recover_x(_g_y, 0)
_G = (_g_x, _g_y, 1, _g_x * _g_y % _p)


def _point_compress(P) -> bytes:
    zinv = _modp_inv(P[2])
    x = P[0] * zinv % _p
    y = P[1] * zinv % _p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _point_decompress(s: bytes):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _p)


def _secret_expand(secret: bytes):
    h = _sha512(secret)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    return a, h[32:]


def ed25519_public(secret: bytes) -> bytes:
    a, _ = _secret_expand(secret)
    return _point_compress(_point_mul(a, _G))


def ed25519_sign(secret: bytes, msg: bytes) -> bytes:
    a, prefix = _secret_expand(secret)
    A = _point_compress(_point_mul(a, _G))
    r = _sha512_modq(prefix + msg)
    R = _point_mul(r, _G)
    Rs = _point_compress(R)
    h = _sha512_modq(Rs + A + msg)
    s = (r + h * a) % _q
    return Rs + int.to_bytes(s, 32, "little")


def ed25519_verify(public: bytes, msg: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    A = _point_decompress(public)
    if A is None:
        return False
    Rs = signature[:32]
    R = _point_decompress(Rs)
    if R is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _q:
        return False
    h = _sha512_modq(Rs + public + msg)
    sB = _point_mul(s, _G)
    hA = _point_mul(h, A)
    return _point_equal(sB, _point_add(R, hA))


# --------------------------------------------------------------------------- #
# Contract primitives (independent reimplementation)
# --------------------------------------------------------------------------- #
def canonical_tag(tag: dict) -> bytes:
    return ("oci-trust-tag-v1\n"
            + f"{tag['repo']}\n"
            + f"{tag['tag']}\n"
            + f"{tag['target_commit']}\n"
            + f"{tag['signer_key_id']}\n").encode("utf-8")


def canon_report(obj: dict) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _s(v) -> str:
    return v if isinstance(v, str) else ""


def _dot_escape(s: str) -> str:
    return str(s).replace("\\", "\\\\").replace('"', '\\"')


def build_dot(kase: dict, status: str, admitted: bool) -> bytes:
    release = kase.get("release", {}) if isinstance(kase, dict) else {}
    tag = kase.get("tag", {}) if isinstance(kase, dict) else {}
    if not isinstance(release, dict):
        release = {}
    if not isinstance(tag, dict):
        tag = {}

    repo = _s(release.get("repo"))
    tag_name = _s(release.get("tag"))
    commit = _s(tag.get("target_commit"))
    signer = _s(tag.get("signer_key_id"))
    image = _s(release.get("image_digest"))

    release_label = repo + "@" + tag_name
    tag_label = "tag " + tag_name
    signer_label = signer if signer != "" else "-"
    commit_label = commit[:12] if commit != "" else "-"
    image_label = image if image != "" else "-"
    color = "green" if admitted else "red"

    lines = [
        "digraph trust {",
        "  rankdir=LR;",
        "  node [shape=box];",
        f'  "release" [label="{_dot_escape(release_label)}"];',
        f'  "signed_tag" [label="{_dot_escape(tag_label)}"];',
        f'  "signer" [label="{_dot_escape(signer_label)}"];',
        f'  "commit" [label="{_dot_escape(commit_label)}"];',
        f'  "image" [label="{_dot_escape(image_label)}"];',
        f'  "decision" [label="{_dot_escape(status)}", style=filled, fillcolor="{color}"];',
        '  "release" -> "signed_tag" [label="claims"];',
        '  "signed_tag" -> "signer" [label="signed_by"];',
        '  "signed_tag" -> "commit" [label="targets"];',
        '  "commit" -> "image" [label="attested"];',
        '  "image" -> "decision" [label="verdict"];',
        "}",
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


# --------------------------------------------------------------------------- #
# Well-formedness (mirrors src/release.js)
# --------------------------------------------------------------------------- #
def _is_object(v) -> bool:
    return isinstance(v, dict)


def _nonempty_str(m, k) -> bool:
    return isinstance(m, dict) and isinstance(m.get(k), str) and m.get(k) != ""


def _valid_string_map(m) -> bool:
    if not isinstance(m, dict):
        return False
    return all(isinstance(v, str) for v in m.values())


def _valid_hooks(h) -> bool:
    if not isinstance(h, dict):
        return False
    for entry in h.values():
        if not isinstance(entry, dict):
            return False
        if not isinstance(entry.get("installed"), bool):
            return False
        if not isinstance(entry.get("enabled"), bool):
            return False
    return True


def well_formed(kase) -> bool:
    if not isinstance(kase, dict):
        return False
    rel = kase.get("release")
    if not isinstance(rel, dict) or not all(_nonempty_str(rel, k)
                                            for k in ("repo", "tag", "target_commit", "image_digest")):
        return False
    tag = kase.get("tag")
    if not isinstance(tag, dict) or not all(_nonempty_str(tag, k)
                                            for k in ("repo", "tag", "target_commit", "signer_key_id", "signature")):
        return False
    if not _valid_string_map(kase.get("refs")):
        return False
    if not _valid_string_map(kase.get("attestation")):
        return False
    if not _valid_hooks(kase.get("hooks")):
        return False
    return True


# --------------------------------------------------------------------------- #
# Scenario: builds the key ring + case, drives the tool, and is its own oracle
# --------------------------------------------------------------------------- #
class Key:
    def __init__(self, seed: bytes, public: bytes, status: str):
        self.seed = seed
        self.public = public
        self.status = status


def _hex_to_bytes(s: str, byte_len: int):
    if not isinstance(s, str) or len(s) != byte_len * 2:
        return None
    try:
        b = bytes.fromhex(s)
    except ValueError:
        return None
    if any(c not in "0123456789abcdef" for c in s):
        return None
    return b


class Scenario:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.keyring_path = self.root / "trusted-keys.json"
        self._keys: dict[str, Key] = {}          # first inserted wins
        self._key_order: list[tuple[str, Key]] = []
        self._case_seq = 0
        self._committed = False

    # --- key ring ----------------------------------------------------------
    def add_key(self, key_id: str, *, status: str = "active", seed: bytes | None = None) -> Key:
        if seed is None:
            material = f"{self.root}|{key_id}|{len(self._key_order)}".encode("utf-8")
            seed = hashlib.sha256(material).digest()
        pub = ed25519_public(seed)
        k = Key(seed, pub, status)
        self._key_order.append((key_id, k))
        if key_id not in self._keys:
            self._keys[key_id] = k
        return k

    def commit(self) -> "Scenario":
        doc = {"keys": []}
        for key_id, k in self._key_order:
            doc["keys"].append({
                "key_id": key_id,
                "algorithm": "ed25519",
                "public_key": k.public.hex(),
                "status": k.status,
            })
        self.keyring_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        self._committed = True
        return self

    def _signing_seed(self, key_id: str) -> bytes:
        for kid, k in reversed(self._key_order):
            if kid == key_id:
                return k.seed
        raise KeyError(f"no signing seed for {key_id}")

    # --- case construction --------------------------------------------------
    def signed_tag(self, *, repo: str, tag: str, target_commit: str, signer_key_id: str,
                   sign_seed: bytes | None = None, sign_commit: str | None = None) -> dict:
        """A signed tag object. `sign_commit` (default: target_commit) is the commit the
        signature actually covers; passing a different one forges a tag moved after
        signing."""
        t = {"repo": repo, "tag": tag, "target_commit": target_commit,
             "signer_key_id": signer_key_id}
        seed = sign_seed if sign_seed is not None else self._signing_seed(signer_key_id)
        signed = dict(t)
        signed["target_commit"] = sign_commit if sign_commit is not None else target_commit
        t["signature"] = ed25519_sign(seed, canonical_tag(signed)).hex()
        return t

    def case(self, *, repo: str, tag: str, target_commit: str, image_digest: str,
             signer_key_id: str, refs: dict | None = None, attestation: dict | None = None,
             hooks: dict | None = None, sign_seed: bytes | None = None,
             sign_commit: str | None = None) -> dict:
        tagobj = self.signed_tag(repo=repo, tag=tag, target_commit=target_commit,
                                 signer_key_id=signer_key_id, sign_seed=sign_seed,
                                 sign_commit=sign_commit)
        return {
            "release": {"repo": repo, "tag": tag, "target_commit": target_commit,
                        "image_digest": image_digest},
            "tag": tagobj,
            "refs": refs if refs is not None else {tag: target_commit},
            "attestation": attestation if attestation is not None else {target_commit: image_digest},
            "hooks": hooks if hooks is not None else {
                "pre-receive": {"installed": True, "enabled": True},
                "update": {"installed": True, "enabled": True},
            },
        }

    # --- oracle -------------------------------------------------------------
    def _lookup(self, key_id):
        return self._keys.get(key_id)

    def decide(self, kase: dict) -> dict:
        rel = kase.get("release", {}) if isinstance(kase, dict) else {}
        tag = kase.get("tag", {}) if isinstance(kase, dict) else {}
        if not isinstance(rel, dict):
            rel = {}
        if not isinstance(tag, dict):
            tag = {}
        echo = {
            "repo": _s(rel.get("repo")),
            "signer_key_id": _s(tag.get("signer_key_id")),
            "tag": _s(rel.get("tag")),
            "target_commit": _s(tag.get("target_commit")),
        }

        def res(status):
            return {"admitted": status == "admitted", **echo, "status": status}

        if not well_formed(kase):
            return res("malformed")

        key = self._lookup(tag["signer_key_id"])
        if key is None:
            return res("unknown_signer")
        if key.status != "active":
            return res("revoked_signer")

        pub = _hex_to_bytes(key.public.hex(), 32)
        sig = _hex_to_bytes(tag["signature"], 64)
        ok = sig is not None and pub is not None and ed25519_verify(pub, canonical_tag(tag), sig)
        if not ok:
            return res("bad_tag_signature")

        refs = kase["refs"]
        if not (rel["repo"] == tag["repo"]
                and rel["tag"] == tag["tag"]
                and rel["target_commit"] == tag["target_commit"]
                and tag["tag"] in refs
                and refs[tag["tag"]] == tag["target_commit"]):
            return res("ref_mismatch")

        attestation = kase["attestation"]
        if tag["target_commit"] not in attestation or attestation[tag["target_commit"]] != rel["image_digest"]:
            return res("digest_mismatch")

        hooks = kase["hooks"]
        for name in REQUIRED_HOOKS:
            h = hooks.get(name)
            if not (isinstance(h, dict) and h.get("installed") is True and h.get("enabled") is True):
                return res("missing_hook")

        return res("admitted")

    # --- run ----------------------------------------------------------------
    def _write_case(self, kase) -> Path:
        self._case_seq += 1
        p = self.root / f"case-{self._case_seq}.json"
        p.write_text(json.dumps(kase, indent=2) + "\n", encoding="utf-8")
        return p

    def _env(self) -> dict:
        e = os.environ.copy()
        e["OCI_TRUST_KEYRING"] = str(self.keyring_path)
        return e

    def run(self, kase) -> tuple[bytes, bytes]:
        """Runs the worker; returns (stdout_bytes, graph_bytes)."""
        assert self._committed, "call commit() before run()"
        casefile = self._write_case(kase)
        graphfile = self.root / f"graph-{self._case_seq}.dot"
        r = subprocess.run([NODE, ENTRY, str(casefile), str(graphfile)],
                           capture_output=True, env=self._env(), timeout=60)
        assert r.returncode == 0, f"tool exited {r.returncode}: {r.stderr.decode(errors='replace')}"
        graph = graphfile.read_bytes() if graphfile.is_file() else b""
        return r.stdout, graph

    def run_and_expect(self, kase):
        exp_obj = self.decide(kase)
        expected = canon_report(exp_obj)
        expected_dot = build_dot(kase, exp_obj["status"], exp_obj["admitted"])
        stdout, graph = self.run(kase)
        return stdout, expected, graph, expected_dot, json.loads(stdout)
