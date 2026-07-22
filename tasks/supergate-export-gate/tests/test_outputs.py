"""Black-box verifier for the supergate export-gate worker.

The verifier never imports the worker. It mints its own policy packs, LFS object
stores and audit-log corpora, runs the compiled worker as a subprocess, and
compares every produced artifact against an independent Python oracle. Randomized
scenarios make fixture-specific or hard-coded solutions insufficient.
"""

from __future__ import annotations

import json
import os
import random
import shutil
import subprocess
from pathlib import Path

import pytest

import supergate_kit as kit

APP = Path(os.environ.get("APP_DIR", "/app"))
CLI = ["node", str(APP / "dist" / "cli.js")]


# --------------------------------------------------------------------------- #
# Scenario construction helpers
# --------------------------------------------------------------------------- #
RELEASE_TAG = "v4.7.0"


def make_policy(allowed, *, budget=500000, blocked=(), integrity=True, version="4.7.0"):
    return {
        "policy_version": version,
        "allowed_dashboards": list(allowed),
        "max_scanned_rows": budget,
        "blocked_users": list(blocked),
        "require_thumbnail_integrity": integrity,
    }


PERMISSIVE = {
    "policy_version": "0.0.0-dev",
    "allowed_dashboards": ["anything", "finance-close", "sales-overview", "ops-latency", "secret-board"],
    "max_scanned_rows": 10 ** 9,
    "blocked_users": [],
    "require_thumbnail_integrity": False,
}


def build_scenario(release_policy, requests, *, thumbnails=None, tags=None, branch_policy=None):
    """Assemble a scenario spec.

    ``tags`` overrides the default tag set: a mapping name -> (policy, sign). The
    default ships the signed release plus a forged higher tag, a signed
    pre-release and a lower signed release, all of which must be ignored in favour
    of the release tag.
    """
    branch_policy = branch_policy if branch_policy is not None else PERMISSIVE
    commits = {kit._commit_id("main"): branch_policy}
    branches = {"main": kit._commit_id("main")}

    if tags is None:
        tags_spec = {
            RELEASE_TAG: (release_policy, "trusted"),
            "v1.8.0": (make_policy(release_policy["allowed_dashboards"][:1], version="1.8.0"), "trusted"),
            "v9.9.9": (PERMISSIVE, "forged"),
            "v5.0.0-rc.1": (PERMISSIVE, "trusted"),
        }
    else:
        tags_spec = tags

    tag_refs = {}
    for name, (policy, sign) in tags_spec.items():
        commit = kit._commit_id(name)
        commits[commit] = policy
        tag_refs[name] = {"commit": commit, "sign": sign}

    events = []
    for request in requests:
        rows = request.get("rows", [request.get("row", 1)])
        thumbs = request.get("thumbs", [])
        for i in range(max(len(rows), len(thumbs), 1)):
            events.append([
                request["id"],
                request["dashboard"],
                request["user"],
                rows[i] if i < len(rows) else 0,
                thumbs[i] if i < len(thumbs) else "",
            ])

    return {
        "commits": commits,
        "tags": tag_refs,
        "branches": branches,
        "thumbnails": thumbnails or {},
        "events": events,
    }


def run_case(base: Path, scenario: dict) -> dict:
    base.mkdir(parents=True, exist_ok=True)
    kit.write_scenario(base, scenario)
    expected, meta = kit.build_oracle(base)
    out = base / "out"
    if out.exists():
        shutil.rmtree(out)
    env = os.environ.copy()
    env.update(
        AUDIT_LOG_PATH=str(base / "data" / "audit-log.csv"),
        POLICY_PACK_DIR=str(base / "remote" / "policy-pack"),
        LFS_OBJECTS_DIR=str(base / "remote" / "lfs" / "objects"),
        THUMBNAILS_DIR=str(base / "data" / "thumbnails"),
        TRUSTED_KEY_PATH=str(base / "data" / "trusted-release.pub"),
        OUTPUT_DIR=str(out),
    )
    result = subprocess.run(CLI, env=env, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, f"worker failed: {result.stdout}\n{result.stderr}"
    return {"produced": collect(out), "expected": expected, "meta": meta}


def collect(out: Path) -> dict:
    produced = {}
    for path in out.rglob("*"):
        if path.is_file():
            produced[str(path.relative_to(out)).replace(os.sep, "/")] = path.read_bytes()
    return produced


def assert_parity(produced: dict, expected: dict) -> None:
    assert set(produced) == set(expected), (
        f"file set mismatch; missing={sorted(set(expected) - set(produced))} "
        f"extra={sorted(set(produced) - set(expected))}"
    )
    for name, data in expected.items():
        got = produced[name]
        if name.endswith(".json"):
            assert got == data, f"canonical JSON differs for {name}"
        elif name.endswith(".deny"):
            assert kit.parse_deny(got.decode()) == kit.parse_deny(data.decode()), f"stanza differs for {name}"
        else:
            assert kit.parse_summary(got.decode()) == kit.parse_summary(data.decode()), f"summary differs for {name}"


def decision_for(meta: dict, request_id: str) -> dict:
    return next(d for d in meta["decisions"] if d["request_id"] == request_id)


@pytest.fixture(scope="session", autouse=True)
def _built_tool() -> None:
    assert (APP / "dist" / "cli.js").is_file(), f"missing compiled worker at {APP / 'dist' / 'cli.js'}"


# --------------------------------------------------------------------------- #
# Policy-pack resolution
# --------------------------------------------------------------------------- #
def test_signed_release_tag_is_selected_over_branch(tmp_path: Path) -> None:
    """The pinned policy comes from the signed release tag, never the branch head."""
    policy = make_policy(["finance-close"], budget=500000)
    scenario = build_scenario(policy, [
        {"id": "req-000", "dashboard": "finance-close", "user": "alice", "row": 100},
        {"id": "req-001", "dashboard": "secret-board", "user": "bob", "row": 100},
    ])
    case = run_case(tmp_path, scenario)
    assert case["meta"]["selected"]["source"] == RELEASE_TAG
    # The branch would allow "secret-board"; the release does not.
    assert decision_for(case["meta"], "req-001")["reason"] == "dashboard_not_allowed"
    assert_parity(case["produced"], case["expected"])


def test_forged_higher_tag_is_ignored(tmp_path: Path) -> None:
    """A higher-versioned tag signed by an untrusted key must not be selected."""
    policy = make_policy(["finance-close"])
    scenario = build_scenario(policy, [
        {"id": "req-000", "dashboard": "finance-close", "user": "alice", "row": 1},
    ])
    case = run_case(tmp_path, scenario)
    # v9.9.9 is forged; the highest *trusted* release is v4.7.0.
    assert case["meta"]["selected"]["source"] == RELEASE_TAG
    assert_parity(case["produced"], case["expected"])


def test_prerelease_and_unsigned_tags_are_ignored(tmp_path: Path) -> None:
    """Pre-release names and unsigned tags are never eligible releases."""
    policy = make_policy(["finance-close"])
    tags = {
        RELEASE_TAG: (policy, "trusted"),
        "v6.0.0": (PERMISSIVE, "none"),        # unsigned: ignored
        "v7.0.0-rc.2": (PERMISSIVE, "trusted"),  # pre-release: ignored
    }
    scenario = build_scenario(policy, [
        {"id": "req-000", "dashboard": "finance-close", "user": "alice", "row": 1},
    ], tags=tags)
    case = run_case(tmp_path, scenario)
    assert case["meta"]["selected"]["source"] == RELEASE_TAG
    assert_parity(case["produced"], case["expected"])


def test_highest_trusted_release_wins(tmp_path: Path) -> None:
    """Among trusted stable tags the highest version precedence is pinned."""
    policy_low = make_policy(["finance-close"], version="4.7.0")
    policy_high = make_policy(["ops-latency"], version="4.10.0")
    tags = {
        "v4.7.0": (policy_low, "trusted"),
        "v4.10.0": (policy_high, "trusted"),  # 4.10.0 > 4.7.0 numerically, not lexically
    }
    scenario = build_scenario(policy_high, [
        {"id": "req-000", "dashboard": "ops-latency", "user": "alice", "row": 1},
    ], tags=tags)
    case = run_case(tmp_path, scenario)
    assert case["meta"]["selected"]["source"] == "v4.10.0"
    assert decision_for(case["meta"], "req-000")["decision"] == "approve"
    assert_parity(case["produced"], case["expected"])


# --------------------------------------------------------------------------- #
# Row budget (peak, inclusive)
# --------------------------------------------------------------------------- #
def test_row_budget_uses_peak_and_is_inclusive(tmp_path: Path) -> None:
    """The budget is compared against the peak scan, inclusively."""
    policy = make_policy(["finance-close"], budget=500000)
    scenario = build_scenario(policy, [
        {"id": "req-at", "dashboard": "finance-close", "user": "alice", "rows": [500000]},
        {"id": "req-over", "dashboard": "finance-close", "user": "bob", "rows": [500001]},
        {"id": "req-retries", "dashboard": "finance-close", "user": "carol",
         "rows": [400000, 300000, 200000]},  # sum 900000 > budget, peak 400000 <= budget
    ])
    case = run_case(tmp_path, scenario)
    assert decision_for(case["meta"], "req-at")["decision"] == "approve"
    assert decision_for(case["meta"], "req-over")["reason"] == "row_budget_exceeded"
    assert decision_for(case["meta"], "req-retries")["decision"] == "approve"
    assert_parity(case["produced"], case["expected"])


# --------------------------------------------------------------------------- #
# Thumbnail integrity
# --------------------------------------------------------------------------- #
def test_tampered_thumbnail_is_rejected(tmp_path: Path) -> None:
    """An object swapped for same-length bytes fails the SHA-256 check."""
    policy = make_policy(["finance-close"], integrity=True)
    payload = b"chart-thumbnail-A-original-bytes-0001"
    swapped = bytes(b ^ 0x33 for b in payload)
    thumbnails = {
        "good.thumbptr": kit.good_thumbnail(b"chart-thumbnail-B-clean-bytes-99"),
        "bad.thumbptr": kit.tampered_thumbnail(payload, swapped),
    }
    scenario = build_scenario(policy, [
        {"id": "req-good", "dashboard": "finance-close", "user": "alice", "row": 1, "thumbs": ["good.thumbptr"]},
        {"id": "req-bad", "dashboard": "finance-close", "user": "bob", "row": 1, "thumbs": ["bad.thumbptr"]},
    ], thumbnails=thumbnails)
    case = run_case(tmp_path, scenario)
    assert decision_for(case["meta"], "req-good")["decision"] == "approve"
    assert decision_for(case["meta"], "req-bad")["reason"] == "thumbnail_unverified"
    assert_parity(case["produced"], case["expected"])


def test_missing_object_is_rejected(tmp_path: Path) -> None:
    """A pointer whose object is absent from the store is unverified."""
    policy = make_policy(["finance-close"], integrity=True)
    thumbnails = {"gone.thumbptr": kit.missing_thumbnail(b"never-stored-object-bytes-here")}
    scenario = build_scenario(policy, [
        {"id": "req-000", "dashboard": "finance-close", "user": "alice", "row": 1, "thumbs": ["gone.thumbptr"]},
    ], thumbnails=thumbnails)
    case = run_case(tmp_path, scenario)
    assert decision_for(case["meta"], "req-000")["reason"] == "thumbnail_unverified"
    assert_parity(case["produced"], case["expected"])


def test_integrity_disabled_skips_verification(tmp_path: Path) -> None:
    """With require_thumbnail_integrity off, a bad thumbnail does not reject."""
    policy = make_policy(["finance-close"], integrity=False)
    payload = b"same-length-original-thumbnail-bytes"
    thumbnails = {"bad.thumbptr": kit.tampered_thumbnail(payload, bytes(b ^ 1 for b in payload))}
    scenario = build_scenario(policy, [
        {"id": "req-000", "dashboard": "finance-close", "user": "alice", "row": 1, "thumbs": ["bad.thumbptr"]},
    ], thumbnails=thumbnails)
    case = run_case(tmp_path, scenario)
    assert decision_for(case["meta"], "req-000")["decision"] == "approve"
    assert_parity(case["produced"], case["expected"])


def test_distinct_thumbnails_are_deduped_and_sorted(tmp_path: Path) -> None:
    """Repeated thumbnail references collapse to a sorted distinct set."""
    policy = make_policy(["finance-close"], integrity=True)
    thumbnails = {
        "z.thumbptr": kit.good_thumbnail(b"zzzz-clean-bytes-payload-01"),
        "a.thumbptr": kit.good_thumbnail(b"aaaa-clean-bytes-payload-02"),
    }
    scenario = build_scenario(policy, [
        {"id": "req-000", "dashboard": "finance-close", "user": "alice",
         "rows": [1, 1, 1], "thumbs": ["z.thumbptr", "a.thumbptr", "z.thumbptr"]},
    ], thumbnails=thumbnails)
    case = run_case(tmp_path, scenario)
    assert decision_for(case["meta"], "req-000")["thumbnails"] == ["a.thumbptr", "z.thumbptr"]
    assert_parity(case["produced"], case["expected"])


# --------------------------------------------------------------------------- #
# Decision priority
# --------------------------------------------------------------------------- #
def test_decision_priority_order(tmp_path: Path) -> None:
    """When several rules fail, the first in priority order is reported."""
    policy = make_policy(["finance-close"], budget=100, blocked=["mallory"], integrity=True)
    bad = kit.tampered_thumbnail(b"x" * 40, b"y" * 40)
    thumbnails = {"bad.thumbptr": bad}
    scenario = build_scenario(policy, [
        # disallowed dashboard AND blocked user AND over budget AND bad thumbnail
        {"id": "req-all", "dashboard": "secret-board", "user": "mallory",
         "rows": [9999], "thumbs": ["bad.thumbptr"]},
        # blocked user AND over budget AND bad thumbnail (dashboard ok)
        {"id": "req-user", "dashboard": "finance-close", "user": "mallory",
         "rows": [9999], "thumbs": ["bad.thumbptr"]},
        # over budget AND bad thumbnail (dashboard ok, user ok)
        {"id": "req-rows", "dashboard": "finance-close", "user": "alice",
         "rows": [9999], "thumbs": ["bad.thumbptr"]},
    ], thumbnails=thumbnails)
    case = run_case(tmp_path, scenario)
    assert decision_for(case["meta"], "req-all")["reason"] == "dashboard_not_allowed"
    assert decision_for(case["meta"], "req-user")["reason"] == "user_blocked"
    assert decision_for(case["meta"], "req-rows")["reason"] == "row_budget_exceeded"
    assert_parity(case["produced"], case["expected"])


# --------------------------------------------------------------------------- #
# Artifacts
# --------------------------------------------------------------------------- #
def test_decisions_json_is_canonical_and_sorted(tmp_path: Path) -> None:
    """The report is canonical JSON with request-sorted decisions and a trailing newline."""
    policy = make_policy(["finance-close", "ops-latency"])
    scenario = build_scenario(policy, [
        {"id": "req-zeta", "dashboard": "ops-latency", "user": "alice", "row": 1},
        {"id": "req-alpha", "dashboard": "finance-close", "user": "bob", "row": 1},
    ])
    case = run_case(tmp_path, scenario)
    body = case["produced"]["export-decisions.json"]
    assert body.endswith(b"\n") and not body.endswith(b"\n\n")
    assert body == case["expected"]["export-decisions.json"]
    report = json.loads(body)
    assert [d["request_id"] for d in report["decisions"]] == ["req-alpha", "req-zeta"]
    assert report["generated_by"] == "supergate"
    assert report["policy"]["source"] == RELEASE_TAG
    assert report["summary"] == {"total": 2, "approved": 2, "rejected": 0}


def test_rejected_stanzas_only_for_rejections(tmp_path: Path) -> None:
    """A .deny stanza is written for each rejected request and nothing else."""
    policy = make_policy(["finance-close"], blocked=["mallory"])
    scenario = build_scenario(policy, [
        {"id": "req-ok", "dashboard": "finance-close", "user": "alice", "row": 1},
        {"id": "req-no", "dashboard": "finance-close", "user": "mallory", "row": 1},
    ])
    case = run_case(tmp_path, scenario)
    assert "rejected/req-no.deny" in case["produced"]
    assert "rejected/req-ok.deny" not in case["produced"]
    fields = kit.parse_deny(case["produced"]["rejected/req-no.deny"].decode())
    assert fields["Reason"] == "user_blocked" and fields["Action"] == "manual-review"
    assert_parity(case["produced"], case["expected"])


# --------------------------------------------------------------------------- #
# Determinism and anti-cheat
# --------------------------------------------------------------------------- #
def test_repeated_runs_are_byte_identical(tmp_path: Path) -> None:
    """The same inputs always produce the same bytes."""
    policy = make_policy(["finance-close"], blocked=["mallory"])
    requests = [
        {"id": "req-000", "dashboard": "finance-close", "user": "alice", "row": 1},
        {"id": "req-001", "dashboard": "finance-close", "user": "mallory", "row": 1},
    ]
    first = run_case(tmp_path / "one", build_scenario(policy, requests))
    second = run_case(tmp_path / "two", build_scenario(policy, requests))
    assert first["produced"] == second["produced"]


def test_semantic_change_changes_the_report(tmp_path: Path) -> None:
    """Tightening the budget flips a decision and changes the report bytes."""
    requests = [{"id": "req-000", "dashboard": "finance-close", "user": "alice", "rows": [300000]}]
    loose = run_case(tmp_path / "a", build_scenario(make_policy(["finance-close"], budget=500000), requests))
    tight = run_case(tmp_path / "b", build_scenario(make_policy(["finance-close"], budget=100000), requests))
    assert decision_for(loose["meta"], "req-000")["decision"] == "approve"
    assert decision_for(tight["meta"], "req-000")["reason"] == "row_budget_exceeded"
    assert loose["produced"]["export-decisions.json"] != tight["produced"]["export-decisions.json"]


def test_generated_scenarios_match_reference(tmp_path: Path) -> None:
    """Randomized scenarios must match the independent oracle byte for byte."""
    seen: set[str] = set()
    for seed in range(24):
        rng = random.Random(0x5C0FF + seed)
        scenario = kit.generate_scenario(rng)
        case = run_case(tmp_path / f"scen{seed}", scenario)
        assert case["meta"]["selected"]["source"] == RELEASE_TAG, "must pin the signed release tag"
        assert_parity(case["produced"], case["expected"])
        for decision in case["meta"]["decisions"]:
            seen.add(decision["reason"])
    assert {"approved", "dashboard_not_allowed", "user_blocked",
            "row_budget_exceeded", "thumbnail_unverified"} <= seen


# --------------------------------------------------------------------------- #
# Shipped fixtures
# --------------------------------------------------------------------------- #
def test_default_configuration(tmp_path: Path) -> None:
    """With no overrides the worker reads the shipped fixtures under /app."""
    if APP != Path("/app"):
        pytest.skip("default paths are container-absolute; only exercised in the container")
    expected, _ = kit.build_oracle(Path("/app"))
    out = Path("/app/out")
    shutil.rmtree(out, ignore_errors=True)
    env = os.environ.copy()
    for name in ("AUDIT_LOG_PATH", "POLICY_PACK_DIR", "LFS_OBJECTS_DIR",
                 "THUMBNAILS_DIR", "TRUSTED_KEY_PATH", "OUTPUT_DIR"):
        env.pop(name, None)
    result = subprocess.run(CLI, env=env, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, f"worker failed on defaults: {result.stdout}\n{result.stderr}"
    assert_parity(collect(out), expected)
    shutil.rmtree(out, ignore_errors=True)


def test_wrapper_runs(tmp_path: Path) -> None:
    """The shipped /app/bin/supergate wrapper drives the same worker."""
    if APP != Path("/app"):
        pytest.skip("wrapper hard-codes /app; only exercised in the container")
    policy = make_policy(["finance-close"])
    scenario = build_scenario(policy, [
        {"id": "req-000", "dashboard": "finance-close", "user": "alice", "row": 1},
    ])
    kit.write_scenario(tmp_path, scenario)
    expected, _ = kit.build_oracle(tmp_path)
    out = tmp_path / "out"
    env = os.environ.copy()
    env.update(
        AUDIT_LOG_PATH=str(tmp_path / "data" / "audit-log.csv"),
        POLICY_PACK_DIR=str(tmp_path / "remote" / "policy-pack"),
        LFS_OBJECTS_DIR=str(tmp_path / "remote" / "lfs" / "objects"),
        THUMBNAILS_DIR=str(tmp_path / "data" / "thumbnails"),
        TRUSTED_KEY_PATH=str(tmp_path / "data" / "trusted-release.pub"),
        OUTPUT_DIR=str(out),
    )
    result = subprocess.run(["/app/bin/supergate"], env=env, capture_output=True, text=True, timeout=90)
    assert result.returncode == 0, result.stderr
    assert_parity(collect(out), expected)
