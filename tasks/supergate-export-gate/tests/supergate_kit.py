"""Independent oracle and fixtures for the supergate verifier.

Nothing here imports the worker under test. The kit re-implements, from scratch
in Python, everything the contract specifies: Ed25519 verification (a compact
RFC 8032 implementation, self-tested against an official vector), signed-release
tag selection, Git LFS object integrity, the audit-log reduction, the export
decision policy, canonical JSON and the exact artifact byte layout. It also mints
randomized but self-consistent scenarios (policy packs, LFS stores, corpora) so
fixture-specific or hard-coded solutions cannot pass.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable

# --------------------------------------------------------------------------- #
# Ed25519 (RFC 8032 reference arithmetic; sign + verify)
# --------------------------------------------------------------------------- #
_b = 256
_q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493


def _H(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _inv(x: int) -> int:
    return pow(x, _q - 2, _q)


_d = -121665 * _inv(121666) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = 4 * _inv(5) % _q
_Bx = _xrecover(_By)
_B = [_Bx % _q, _By % _q]


def _edwards(P: list[int], Q: list[int]) -> list[int]:
    x1, y1 = P
    x2, y2 = Q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + _d * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - _d * x1 * x2 * y1 * y2)
    return [x3 % _q, y3 % _q]


def _scalarmult(P: list[int], e: int) -> list[int]:
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _bit(h: bytes, i: int) -> int:
    return (h[i // 8] >> (i % 8)) & 1


def _encodeint(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _encodepoint(P: list[int]) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(_b - 1)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(_b // 8))


def _secret_scalar(sk: bytes) -> int:
    h = _H(sk)
    return 2 ** (_b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, _b - 2))


def ed25519_publickey(sk: bytes) -> bytes:
    return _encodepoint(_scalarmult(_B, _secret_scalar(sk)))


def _Hint(m: bytes) -> int:
    h = _H(m)
    return sum(2 ** i * _bit(h, i) for i in range(2 * _b))


def ed25519_sign(message: bytes, sk: bytes, pk: bytes) -> bytes:
    h = _H(sk)
    a = _secret_scalar(sk)
    r = _Hint(h[_b // 8:_b // 4] + message)
    R = _scalarmult(_B, r)
    S = (r + _Hint(_encodepoint(R) + pk + message) * a) % _L
    return _encodepoint(R) + _encodeint(S)


def _decodepoint(s: bytes) -> list[int]:
    y = int.from_bytes(s, "little") & ((1 << (_b - 1)) - 1)
    x = _xrecover(y)
    if x & 1 != _bit(s, _b - 1):
        x = _q - x
    P = [x, y]
    if (-x * x + y * y - 1 - _d * x * x * y * y) % _q != 0:
        raise ValueError("point off curve")
    return P


def ed25519_verify(signature: bytes, message: bytes, pk: bytes) -> bool:
    if len(signature) != 64 or len(pk) != 32:
        return False
    try:
        R = _decodepoint(signature[:32])
        A = _decodepoint(pk)
    except Exception:
        return False
    S = int.from_bytes(signature[32:], "little")
    if S >= _L:
        return False
    h = _Hint(signature[:32] + pk + message)
    return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))


# Trusted release key (private half lives only in the verifier). The forge key
# stands in for an attacker who can produce well-formed but untrusted signatures.
TRUSTED_SEED = bytes.fromhex("1a2b3c4d5e6f70819293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9")
TRUSTED_PUB = ed25519_publickey(TRUSTED_SEED)
FORGE_SEED = bytes.fromhex("f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f")
FORGE_PUB = ed25519_publickey(FORGE_SEED)


def _selftest() -> None:
    sk = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    pk = ed25519_publickey(sk)
    assert pk.hex() == "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    sig = ed25519_sign(b"\x72", sk, pk)
    assert sig.hex() == (
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    )
    assert ed25519_verify(sig, b"\x72", pk)
    assert not ed25519_verify(sig, b"\x73", pk)


_selftest()


def sign_commit(commit: str, seed: bytes) -> str:
    pub = ed25519_publickey(seed)
    return ed25519_sign(commit.encode("ascii"), seed, pub).hex()


# --------------------------------------------------------------------------- #
# Canonical JSON
# --------------------------------------------------------------------------- #
def canonical_json(value: Any) -> bytes:
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


# --------------------------------------------------------------------------- #
# Audit-log reduction (independent of DuckDB)
# --------------------------------------------------------------------------- #
def reduce_corpus(audit_log_path: Path) -> list[dict]:
    by_request: dict[str, dict] = {}
    with audit_log_path.open("r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            rid = row["request_id"]
            entry = by_request.setdefault(
                rid,
                {"request_id": rid, "dashboard": row["dashboard"],
                 "requested_by": row["requested_by"], "scanned_rows": 0, "thumbs": set()},
            )
            entry["scanned_rows"] = max(entry["scanned_rows"], int(row["rows_scanned"]))
            thumbnail = row["thumbnail"]
            if thumbnail:
                entry["thumbs"].add(thumbnail)
    summaries = []
    for rid in sorted(by_request):
        entry = by_request[rid]
        summaries.append({
            "request_id": rid,
            "dashboard": entry["dashboard"],
            "requested_by": entry["requested_by"],
            "scanned_rows": entry["scanned_rows"],
            "thumbnails": sorted(entry["thumbs"]),
        })
    return summaries


# --------------------------------------------------------------------------- #
# Policy-pack resolution
# --------------------------------------------------------------------------- #
_STABLE_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")


def select_policy(policy_pack_dir: Path, trusted_key_path: Path) -> dict:
    refs = json.loads((policy_pack_dir / "refs.json").read_text(encoding="utf-8"))
    trusted_pub = bytes.fromhex(trusted_key_path.read_text(encoding="utf-8").strip())

    best = None
    for name, ref in (refs.get("tags") or {}).items():
        match = _STABLE_TAG.match(name)
        if match is None:
            continue
        try:
            signature = bytes.fromhex(ref["signature"])
        except (ValueError, KeyError):
            continue
        if not ed25519_verify(signature, ref["commit"].encode("ascii"), trusted_pub):
            continue
        version = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
        if best is None or version > best[0]:
            best = (version, name, ref["commit"])

    if best is None:
        raise ValueError("no signed release tag found in policy pack")
    _, source, commit = best
    policy = json.loads((policy_pack_dir / "commits" / commit / "policy.json").read_text(encoding="utf-8"))
    return {"source": source, "commit": commit, "policy": policy}


# --------------------------------------------------------------------------- #
# Git LFS integrity
# --------------------------------------------------------------------------- #
def _parse_pointer(text: str) -> dict | None:
    oid = None
    size = None
    for raw in text.split("\n"):
        line = raw.strip()
        if line.startswith("oid sha256:"):
            oid = line[len("oid sha256:"):].strip()
        elif line.startswith("size "):
            try:
                size = int(line[len("size "):].strip())
            except ValueError:
                return None
    if oid is None or size is None:
        return None
    return {"oid": oid, "size": size}


def verify_thumbnail(thumbnails_dir: Path, objects_dir: Path, name: str) -> bool:
    pointer_path = thumbnails_dir / name
    if not pointer_path.is_file():
        return False
    pointer = _parse_pointer(pointer_path.read_text(encoding="utf-8"))
    if pointer is None:
        return False
    oid = pointer["oid"]
    obj = objects_dir / oid[0:2] / oid[2:4] / oid
    if not obj.is_file():
        return False
    data = obj.read_bytes()
    if len(data) != pointer["size"]:
        return False
    return hashlib.sha256(data).hexdigest() == oid


# --------------------------------------------------------------------------- #
# Decision policy
# --------------------------------------------------------------------------- #
def decide(request: dict, policy: dict, verify: Callable[[str], bool]) -> dict:
    base = {
        "request_id": request["request_id"],
        "dashboard": request["dashboard"],
        "requested_by": request["requested_by"],
        "scanned_rows": request["scanned_rows"],
        "thumbnails": request["thumbnails"],
    }
    reason = None
    if request["dashboard"] not in policy["allowed_dashboards"]:
        reason = "dashboard_not_allowed"
    elif request["requested_by"] in policy["blocked_users"]:
        reason = "user_blocked"
    elif request["scanned_rows"] > policy["max_scanned_rows"]:
        reason = "row_budget_exceeded"
    elif policy["require_thumbnail_integrity"] and any(not verify(name) for name in request["thumbnails"]):
        reason = "thumbnail_unverified"
    if reason is None:
        return {**base, "decision": "approve", "reason": "approved"}
    return {**base, "decision": "reject", "reason": reason}


# --------------------------------------------------------------------------- #
# Artifact rendering
# --------------------------------------------------------------------------- #
def _render_summary(selected: dict, decisions: list[dict]) -> bytes:
    approved = sum(1 for d in decisions if d["decision"] == "approve")
    rejected = len(decisions) - approved
    lines = [
        "supergate export gate",
        f"Policy: {selected['source']} ({selected['commit']}) v{selected['policy']['policy_version']}",
        f"Requests: {len(decisions)}  Approved: {approved}  Rejected: {rejected}",
        "",
    ]
    for d in decisions:
        verdict = "APPROVE" if d["decision"] == "approve" else "REJECT"
        lines.append(f"{d['request_id']}  {verdict}  {d['dashboard']}  {d['reason']}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def build_oracle(base: Path) -> tuple[dict[str, bytes], dict]:
    """Compute the expected artifacts from the input files under ``base``."""
    policy_pack = base / "remote" / "policy-pack"
    objects = base / "remote" / "lfs" / "objects"
    thumbnails = base / "data" / "thumbnails"
    trusted_key = base / "data" / "trusted-release.pub"
    audit_log = base / "data" / "audit-log.csv"

    selected = select_policy(policy_pack, trusted_key)
    requests = reduce_corpus(audit_log)

    cache: dict[str, bool] = {}

    def verify(name: str) -> bool:
        if name not in cache:
            cache[name] = verify_thumbnail(thumbnails, objects, name)
        return cache[name]

    decisions = [decide(request, selected["policy"], verify) for request in requests]
    decisions.sort(key=lambda d: d["request_id"])
    approved = sum(1 for d in decisions if d["decision"] == "approve")

    report = {
        "generated_by": "supergate",
        "policy": {"source": selected["source"], "commit": selected["commit"],
                   "version": selected["policy"]["policy_version"]},
        "summary": {"total": len(decisions), "approved": approved, "rejected": len(decisions) - approved},
        "decisions": decisions,
    }
    artifacts: dict[str, bytes] = {
        "export-decisions.json": canonical_json(report),
        "summary.txt": _render_summary(selected, decisions),
    }
    for d in decisions:
        if d["decision"] == "reject":
            artifacts[f"rejected/{d['request_id']}.deny"] = (
                f"Request: {d['request_id']}\nDashboard: {d['dashboard']}\n"
                f"User: {d['requested_by']}\nReason: {d['reason']}\nAction: manual-review\n"
            ).encode("utf-8")
    return artifacts, {"selected": selected, "decisions": decisions, "requests": requests}


# --------------------------------------------------------------------------- #
# Artifact parsers (content and order strict; incidental whitespace tolerated)
# --------------------------------------------------------------------------- #
def parse_deny(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        name, sep, value = line.partition(":")
        if not sep:
            raise ValueError(f"not a stanza field: {raw!r}")
        fields[name.strip()] = value.strip()
    return fields


def parse_summary(text: str) -> dict:
    if not text.endswith("\n"):
        raise ValueError("summary must end with a newline")
    lines = text.splitlines()
    lines = [line for line in lines if line.strip() != ""]
    if not lines or lines[0].strip() != "supergate export gate":
        raise ValueError("missing summary title")
    header = {"policy": lines[1].strip(), "counts": lines[2].strip()}
    rows = []
    for line in lines[3:]:
        parts = re.split(r"\s{2,}", line.strip())
        if len(parts) != 4:
            raise ValueError(f"unexpected summary row: {line!r}")
        rows.append(tuple(parts))
    return {"header": header, "rows": rows}


# --------------------------------------------------------------------------- #
# Scenario writer
# --------------------------------------------------------------------------- #
def write_scenario(base: Path, scenario: dict) -> None:
    """Materialize a scenario spec as the exact input tree the worker reads."""
    policy_pack = base / "remote" / "policy-pack"
    objects = base / "remote" / "lfs" / "objects"
    thumbnails = base / "data" / "thumbnails"
    (base / "data").mkdir(parents=True, exist_ok=True)
    thumbnails.mkdir(parents=True, exist_ok=True)
    policy_pack.mkdir(parents=True, exist_ok=True)

    (base / "data" / "trusted-release.pub").write_text(TRUSTED_PUB.hex() + "\n", encoding="utf-8", newline="\n")

    # Policy commits.
    for commit, policy in scenario["commits"].items():
        commit_dir = policy_pack / "commits" / commit
        commit_dir.mkdir(parents=True, exist_ok=True)
        (commit_dir / "policy.json").write_text(
            json.dumps(policy, indent=2) + "\n", encoding="utf-8", newline="\n")

    # Refs (branches + signed/forged/unsigned tags).
    tags: dict[str, dict] = {}
    for name, tag in scenario["tags"].items():
        commit = tag["commit"]
        mode = tag["sign"]
        if mode == "trusted":
            signature = sign_commit(commit, TRUSTED_SEED)
        elif mode == "forged":
            signature = sign_commit(commit, FORGE_SEED)
        else:  # "none"
            signature = "00" * 64
        tags[name] = {"commit": commit, "signature": signature}
    refs = {"branches": scenario["branches"], "tags": tags}
    (policy_pack / "refs.json").write_text(
        json.dumps(refs, indent=2) + "\n", encoding="utf-8", newline="\n")

    # LFS objects and thumbnail pointer files.
    for name, thumb in scenario["thumbnails"].items():
        oid = thumb["declared_oid"]
        size = thumb["declared_size"]
        (thumbnails / name).write_text(
            "version https://git-lfs.github.com/spec/v1\n"
            f"oid sha256:{oid}\nsize {size}\n",
            encoding="utf-8", newline="\n",
        )
        stored = thumb["stored"]
        if stored is not None:
            obj_dir = objects / oid[0:2] / oid[2:4]
            obj_dir.mkdir(parents=True, exist_ok=True)
            (obj_dir / oid).write_bytes(stored)

    # Audit-log CSV.
    with (base / "data" / "audit-log.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["request_id", "dashboard", "requested_by", "rows_scanned", "thumbnail"])
        for event in scenario["events"]:
            writer.writerow(event)


# --------------------------------------------------------------------------- #
# Scenario helpers
# --------------------------------------------------------------------------- #
def good_thumbnail(payload: bytes) -> dict:
    oid = hashlib.sha256(payload).hexdigest()
    return {"declared_oid": oid, "declared_size": len(payload), "stored": payload}


def tampered_thumbnail(payload: bytes, swapped: bytes) -> dict:
    """Pointer commits to ``payload`` but the stored object holds ``swapped``
    (same length, different bytes) - passes a size-only check, fails a hash."""
    assert len(payload) == len(swapped) and payload != swapped
    oid = hashlib.sha256(payload).hexdigest()
    return {"declared_oid": oid, "declared_size": len(payload), "stored": swapped}


def missing_thumbnail(payload: bytes) -> dict:
    oid = hashlib.sha256(payload).hexdigest()
    return {"declared_oid": oid, "declared_size": len(payload), "stored": None}


def _commit_id(tag: str) -> str:
    return hashlib.sha256(f"supergate-commit-{tag}".encode()).hexdigest()[:40]


def generate_scenario(rng) -> dict:
    """Mint one randomized but self-consistent scenario."""
    dashboards = ["finance-close", "sales-overview", "ops-latency", "exec-weekly",
                  "growth-funnel", "risk-heatmap", "supply-eta", "churn-watch"]
    allowed = sorted(rng.sample(dashboards, rng.randrange(3, 6)))
    disallowed = [d for d in dashboards if d not in allowed]
    users = ["alice", "bob", "carol", "dave", "erin", "frank"]
    blocked = sorted(rng.sample(["svc-legacy", "exp-bot", "batch-runner"], rng.randrange(1, 3)))
    budget = rng.choice([250000, 500000, 750000])
    require_integrity = rng.random() < 0.85

    release_policy = {
        "policy_version": f"{rng.randrange(2, 5)}.{rng.randrange(0, 9)}.0",
        "allowed_dashboards": allowed,
        "max_scanned_rows": budget,
        "blocked_users": blocked,
        "require_thumbnail_integrity": require_integrity,
    }
    # A deliberately permissive dev policy on the branch and a permissive forged
    # tag: if the worker follows either, decisions visibly change.
    permissive = {
        "policy_version": "0.0.0-dev",
        "allowed_dashboards": dashboards,
        "max_scanned_rows": 100000000,
        "blocked_users": [],
        "require_thumbnail_integrity": False,
    }
    older_policy = {**release_policy, "policy_version": "1.0.0",
                    "allowed_dashboards": allowed[:2] if len(allowed) > 2 else allowed}

    winner = f"v{rng.randrange(2, 5)}.{rng.randrange(1, 9)}.{rng.randrange(0, 9)}"
    # Guarantee uniqueness / ordering of the winning stable version.
    winner = "v4.7.0"
    release_policy["policy_version"] = "4.7.0"
    commits = {
        _commit_id("main"): permissive,
        _commit_id(winner): release_policy,
        _commit_id("v1.8.0"): older_policy,
        _commit_id("v9.9.9"): permissive,
        _commit_id("v5.0.0-rc.1"): permissive,
    }
    tags = {
        winner: {"commit": _commit_id(winner), "sign": "trusted"},
        "v1.8.0": {"commit": _commit_id("v1.8.0"), "sign": "trusted"},
        "v9.9.9": {"commit": _commit_id("v9.9.9"), "sign": "forged"},
        "v5.0.0-rc.1": {"commit": _commit_id("v5.0.0-rc.1"), "sign": "trusted"},
    }
    branches = {"main": _commit_id("main")}

    # Thumbnails: a mix of good, tampered and missing objects.
    thumbnails: dict[str, dict] = {}
    good_names: list[str] = []
    bad_names: list[str] = []
    for i in range(rng.randrange(4, 8)):
        payload = bytes((rng.randrange(0, 256) for _ in range(rng.randrange(24, 64))))
        name = f"thumb-{i}.thumbptr"
        roll = rng.random()
        if roll < 0.6:
            thumbnails[name] = good_thumbnail(payload)
            good_names.append(name)
        elif roll < 0.85:
            swapped = bytes((b ^ 0x5A for b in payload))
            thumbnails[name] = tampered_thumbnail(payload, swapped)
            bad_names.append(name)
        else:
            thumbnails[name] = missing_thumbnail(payload)
            bad_names.append(name)
    if not good_names:  # make sure at least one clean thumbnail exists
        payload = b"clean-thumbnail-payload-bytes!!"
        thumbnails["thumb-clean.thumbptr"] = good_thumbnail(payload)
        good_names.append("thumb-clean.thumbptr")

    # Requests / events. Force coverage of every reason branch and the
    # sum-vs-max trap (a multi-event request whose peak is under budget but whose
    # sum is over it).
    events: list[list] = []
    plans: list[tuple] = [
        ("clean", allowed[0], "alice", [budget // 2], [good_names[0]]),
        ("atbudget", allowed[0], "bob", [budget], []),
        ("retries", allowed[0], "carol", [budget - 1, budget - 2, budget - 3], []),
        ("baddash", disallowed[0] if disallowed else allowed[0], "dave", [10], []),
        ("blocked", allowed[0], blocked[0], [10], []),
        ("overrows", allowed[0], "erin", [budget + 1], []),
        ("badthumb", allowed[0], "frank", [10], [bad_names[0]] if bad_names else [good_names[0]]),
    ]
    for i in range(rng.randrange(3, 7)):
        dash = rng.choice(allowed)
        user = rng.choice(users)
        rows = [rng.randrange(1, budget + 2)]
        thumbs = rng.sample(good_names, min(len(good_names), rng.randrange(0, 2)))
        plans.append((f"rng{i}", dash, user, rows, thumbs))

    for index, (tag, dash, user, rows_list, thumbs) in enumerate(plans):
        rid = f"req-{index:03d}"
        # Spread the peak/retry rows across events; attach thumbnails to events.
        max_events = max(len(rows_list), len(thumbs), 1)
        for e in range(max_events):
            rows = rows_list[e] if e < len(rows_list) else 0
            thumb = thumbs[e] if e < len(thumbs) else ""
            events.append([rid, dash, user, rows, thumb])

    return {
        "commits": commits,
        "tags": tags,
        "branches": branches,
        "thumbnails": thumbnails,
        "events": events,
    }
