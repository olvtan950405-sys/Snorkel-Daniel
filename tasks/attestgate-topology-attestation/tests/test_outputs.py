"""Black-box verifier for the attestgate topology attestation gate.

Every case mints fresh Ed25519 keys, a GraphML topology, FFprobe records, and per-edge
signatures, runs the compiled Go tool, and compares its stdout to an independent Python
reimplementation of the contract (see attestkit). Keys and signatures differ every run,
so hard-coded output cannot pass.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

import attestkit as kit

APP = Path(os.environ.get("APP_DIR", "/app"))


def base_snapshot(tmp_path: Path) -> kit.Snapshot:
    """Three relays, three attested edges (a non-power-of-two count, so the Merkle
    split matters)."""
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.add_signer("relay-b")
    s.add_signer("relay-c")
    s.attested_edge("e1", "relay-a", "relay-b", "seg-1", "relay-a")
    s.attested_edge("e2", "relay-b", "relay-c", "seg-2", "relay-b")
    s.attested_edge("e3", "relay-c", "relay-a", "seg-3", "relay-c")
    return s.commit()


# --------------------------------------------------------------------------- #
# Happy path / shape
# --------------------------------------------------------------------------- #
def test_clean_snapshot_all_attested(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["ok"] is True
    assert obj["summary"] == {"attested": 3}
    assert {e["edge"]: e["status"] for e in obj["edges"]} == {
        "e1": "attested", "e2": "attested", "e3": "attested"}
    assert len(obj["merkle_root"]) == 64
    assert actual == expected


def test_response_is_canonical_json(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    actual, expected, _ = kit.run_and_expect(s)
    assert actual.endswith(b"\n") and not actual.endswith(b"\n\n")
    assert b", " not in actual and b": " not in actual
    assert kit.canon_report(json.loads(actual)) == actual
    assert actual == expected


def test_edges_sorted_by_id_and_network_echoed(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.network = "relaycast-testnet"
    s.add_signer("relay-a")
    s.attested_edge("zeta", "relay-a", "relay-b", "seg-z", "relay-a")
    s.attested_edge("alpha", "relay-b", "relay-a", "seg-a", "relay-a")
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert [e["edge"] for e in obj["edges"]] == ["alpha", "zeta"]
    assert obj["network"] == "relaycast-testnet"
    assert actual == expected


# --------------------------------------------------------------------------- #
# GraphML structure gates
# --------------------------------------------------------------------------- #
def test_broken_edge_endpoint_not_a_node(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.add_node("relay-a")
    s.write_probe("seg-1", s.make_probe("seg-1"))
    s.add_edge("e1", "relay-a", "ghost", "seg-1", "relay-a")  # target undeclared
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "broken_edge"
    assert actual == expected


def test_broken_edge_missing_signer_data(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.add_node("relay-a")
    s.add_node("relay-b")
    s.write_probe("seg-1", s.make_probe("seg-1"))
    s.add_edge("e1", "relay-a", "relay-b", "seg-1", "relay-a",
               datas=[("segment", "seg-1")])  # no signer data
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "broken_edge"
    assert obj["edges"][0]["signer"] == ""
    assert actual == expected


def test_broken_edge_duplicate_segment_data(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.add_node("relay-a")
    s.add_node("relay-b")
    s.write_probe("seg-1", s.make_probe("seg-1"))
    s.add_edge("e1", "relay-a", "relay-b", "seg-1", "relay-a",
               datas=[("segment", "seg-1"), ("segment", "seg-2"), ("signer", "relay-a")])
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "broken_edge"
    assert obj["edges"][0]["segment"] == "seg-1"  # first occurrence reported
    assert actual == expected


def test_idless_edge_is_ignored(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.attested_edge("keep", "relay-a", "relay-b", "seg-k", "relay-a")
    s.write_probe("seg-ghost", s.make_probe("seg-ghost"))
    s.add_edge(None, "relay-a", "relay-b", "seg-ghost", "relay-a")  # no id
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert [e["edge"] for e in obj["edges"]] == ["keep"]
    assert actual == expected


# --------------------------------------------------------------------------- #
# Probe validation gates
# --------------------------------------------------------------------------- #
def _one_edge_with_probe(tmp_path: Path, record: dict) -> kit.Snapshot:
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.add_node("relay-a")
    s.add_node("relay-b")
    (s.probes / "seg-1.json").write_text(json.dumps(record, indent=2) + "\n")
    s.add_edge("e1", "relay-a", "relay-b", "seg-1", "relay-a")
    return s.commit()


def test_bad_probe_two_video_streams(tmp_path: Path) -> None:
    rec = kit.Snapshot(tmp_path / "_scratch").make_probe("seg-1", streams=[
        {"index": 0, "codec_type": "video", "codec_name": "h264", "packets": 10, "bytes": 100},
        {"index": 1, "codec_type": "video", "codec_name": "h264", "packets": 10, "bytes": 100},
    ])
    s = _one_edge_with_probe(tmp_path, rec)
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "bad_probe"
    assert actual == expected


def test_bad_probe_no_video_stream(tmp_path: Path) -> None:
    rec = kit.Snapshot(tmp_path / "_scratch").make_probe("seg-1", streams=[
        {"index": 0, "codec_type": "audio", "codec_name": "aac", "packets": 10, "bytes": 100},
    ])
    s = _one_edge_with_probe(tmp_path, rec)
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "bad_probe"
    assert actual == expected


def test_bad_probe_nb_streams_mismatch(tmp_path: Path) -> None:
    rec = kit.Snapshot(tmp_path / "_scratch").make_probe("seg-1", nb_streams=3)  # only 2 streams
    s = _one_edge_with_probe(tmp_path, rec)
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "bad_probe"
    assert actual == expected


def test_bad_probe_wrong_format_name(tmp_path: Path) -> None:
    rec = kit.Snapshot(tmp_path / "_scratch").make_probe("seg-1")
    rec["format"]["format_name"] = "mp4"
    s = _one_edge_with_probe(tmp_path, rec)
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "bad_probe"
    assert actual == expected


def test_bad_probe_bad_duration_format(tmp_path: Path) -> None:
    rec = kit.Snapshot(tmp_path / "_scratch").make_probe("seg-1", duration="6.00000")  # 5 digits
    s = _one_edge_with_probe(tmp_path, rec)
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "bad_probe"
    assert actual == expected


def test_bad_probe_non_integer_packets(tmp_path: Path) -> None:
    rec = kit.Snapshot(tmp_path / "_scratch").make_probe("seg-1", streams=[
        {"index": 0, "codec_type": "video", "codec_name": "h264", "packets": 10.5, "bytes": 100},
    ])
    s = _one_edge_with_probe(tmp_path, rec)
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "bad_probe"
    assert actual == expected


def test_bad_probe_segment_field_mismatch(tmp_path: Path) -> None:
    rec = kit.Snapshot(tmp_path / "_scratch").make_probe("seg-OTHER")  # inner segment != file name
    s = _one_edge_with_probe(tmp_path, rec)
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "bad_probe"
    assert actual == expected


def test_bad_probe_missing_file(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.add_node("relay-a")
    s.add_node("relay-b")
    s.add_edge("e1", "relay-a", "relay-b", "seg-absent", "relay-a")  # no probe written
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "bad_probe"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Canonicalization (probe digest) — attested despite shuffled streams / units
# --------------------------------------------------------------------------- #
def test_attested_with_shuffled_streams(tmp_path: Path) -> None:
    """Streams stored out of index order must still attest: the canonical descriptor
    sorts by index before hashing."""
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    shuffled = [
        {"index": 2, "codec_type": "audio", "codec_name": "aac", "packets": 90, "bytes": 5000},
        {"index": 0, "codec_type": "video", "codec_name": "h264", "packets": 300, "bytes": 150000},
        {"index": 1, "codec_type": "audio", "codec_name": "mp3", "packets": 88, "bytes": 4000},
    ]
    s.attested_edge("e1", "relay-a", "relay-b", "seg-1", "relay-a", streams=shuffled)
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "attested"
    assert actual == expected


def test_attested_subsecond_duration_and_int_size(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.attested_edge("e1", "relay-a", "relay-b", "seg-1", "relay-a",
                    duration="0.500000", size=188752)  # size as int, duration -> 500 ms
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "attested"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Signer / signature gates
# --------------------------------------------------------------------------- #
def test_unknown_signer(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.add_node("relay-a")
    s.add_node("relay-b")
    s.write_probe("seg-1", s.make_probe("seg-1"))
    s.add_edge("e1", "relay-a", "relay-b", "seg-1", "relay-nope")
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "unknown_signer"
    assert actual == expected


def test_missing_signature_file(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.add_node("relay-a")
    s.add_node("relay-b")
    s.write_probe("seg-1", s.make_probe("seg-1"))
    s.add_edge("e1", "relay-a", "relay-b", "seg-1", "relay-a")  # no sig file
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "missing_signature"
    assert actual == expected


def test_bad_signature_tampered_probe(tmp_path: Path) -> None:
    """After signing, bump a probe byte so the digest — and thus the signed message —
    no longer matches."""
    s = base_snapshot(tmp_path)
    rec = s.make_probe("seg-1")
    rec["streams"][0]["packets"] = 999999  # was signed with 300
    (s.probes / "seg-1.json").write_text(json.dumps(rec, indent=2) + "\n")
    actual, expected, obj = kit.run_and_expect(s)
    st = {e["edge"]: e["status"] for e in obj["edges"]}
    assert st["e1"] == "bad_signature"
    assert obj["ok"] is False
    assert actual == expected


def test_bad_signature_wrong_signer_key(tmp_path: Path) -> None:
    """An edge signed by relay-b but naming relay-a as its signer fails verification."""
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.add_signer("relay-b")
    s.add_node("relay-a")
    s.add_node("relay-b")
    s.write_probe("seg-1", s.make_probe("seg-1"))
    s.add_edge("e1", "relay-a", "relay-b", "seg-1", "relay-a")
    s.sign_edge("e1", "relay-b", s.correct_message("e1", "relay-a", "relay-b", "seg-1"))
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "bad_signature"
    assert actual == expected


def test_binding_forgery_is_rejected(tmp_path: Path) -> None:
    """An endpoint-blind signature (a forger exploiting a verifier that fails to bind
    the edge path) must be bad_signature: the message binds source and target."""
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.attested_edge("e-ok", "relay-a", "relay-b", "seg-ok", "relay-a")
    s.write_probe("seg-forge", s.make_probe("seg-forge"))
    s.add_edge("e-forge", "relay-a", "relay-b", "seg-forge", "relay-a")
    s.sign_pathless("e-forge", "relay-a", "seg-forge")
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    st = {e["edge"]: e["status"] for e in obj["edges"]}
    assert st == {"e-ok": "attested", "e-forge": "bad_signature"}, "path-blind forgery was accepted"
    assert obj["ok"] is False
    assert actual == expected


def test_retarget_tamper_is_rejected(tmp_path: Path) -> None:
    """A legitimately signed edge whose target is rewired to a different node must fail:
    the signature is bound to the original endpoints."""
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.add_node("relay-a")
    s.add_node("relay-b")
    s.add_node("relay-evil")
    s.write_probe("seg-1", s.make_probe("seg-1"))
    # sign for a->b, but publish the edge as a->relay-evil
    s.add_edge("e1", "relay-a", "relay-evil", "seg-1", "relay-a")
    s.sign_edge("e1", "relay-a", s.correct_message("e1", "relay-a", "relay-b", "seg-1"))
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "bad_signature"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Key ring parsing
# --------------------------------------------------------------------------- #
def test_keyring_ignores_non_ed25519_and_bad_length(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.add_keyring_entry({"id": "relay-a", "alg": "rsa", "key": kit.b64url(b"\x00" * 32)})
    s.add_keyring_entry({"id": "relay-short", "alg": "ed25519", "key": kit.b64url(b"\x01" * 16)})
    s.attested_edge("e1", "relay-a", "relay-b", "seg-1", "relay-a")
    s.commit()
    # relay-a's real ed25519 entry was added first, so it still verifies.
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "attested"
    assert actual == expected


def test_keyring_duplicate_id_first_wins(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")  # real key first
    s.add_keyring_entry({"id": "relay-a", "alg": "ed25519", "key": kit.b64url(b"\x02" * 32)})
    s.attested_edge("e1", "relay-a", "relay-b", "seg-1", "relay-a")
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["edges"][0]["status"] == "attested"
    assert actual == expected


# --------------------------------------------------------------------------- #
# Mixed report + determinism
# --------------------------------------------------------------------------- #
def test_mixed_statuses_summary_and_ok(tmp_path: Path) -> None:
    s = kit.Snapshot(tmp_path)
    s.add_signer("relay-a")
    s.attested_edge("a-ok", "relay-a", "relay-b", "seg-ok", "relay-a")
    s.write_probe("seg-uns", s.make_probe("seg-uns"))
    s.add_edge("b-uns", "relay-a", "relay-b", "seg-uns", "relay-x")
    s.add_edge("c-brk", "relay-a", "nowhere", "seg-ok", "relay-a")
    s.commit()
    actual, expected, obj = kit.run_and_expect(s)
    assert obj["summary"] == {"attested": 1, "unknown_signer": 1, "broken_edge": 1}
    assert obj["ok"] is False
    assert actual == expected


def test_repeated_runs_byte_identical(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    assert s.run() == s.run()


def test_semantic_change_flips_verdict(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    clean = s.run()
    rec = s.make_probe("seg-1")
    rec["streams"][0]["bytes"] = 1  # was signed with a different digest
    (s.probes / "seg-1.json").write_text(json.dumps(rec, indent=2) + "\n")
    dirty = s.run()
    assert clean != dirty
    assert b'"ok":true' in clean and b'"ok":false' in dirty


def test_merkle_root_changes_when_an_edge_drops(tmp_path: Path) -> None:
    s = base_snapshot(tmp_path)
    before = json.loads(s.run())["merkle_root"]
    # break e2's probe so only e1,e3 remain attested -> root must change
    (s.probes / "seg-2.json").write_text("{ not json")
    after = json.loads(s.run())["merkle_root"]
    assert before != after


# --------------------------------------------------------------------------- #
# Randomized parity + branch coverage
# --------------------------------------------------------------------------- #
def test_random_snapshots_match_oracle(tmp_path: Path) -> None:
    import random

    seen = set()
    for i in range(12):
        rng = random.Random(0xA77E57 + i)
        s = kit.Snapshot(tmp_path / f"r{i}")
        for sid in ("relay-a", "relay-b", "relay-c"):
            s.add_signer(sid)

        plans = [
            ("attested", "attested"),
            ("attested2", "attested"),
            ("forge", "forge"),
            ("badprobe", "badprobe"),
            ("unknown", "unknown"),
            ("missing", "missing"),
            ("broken", "broken"),
            ("tamper", "tamper"),
        ]
        rng.shuffle(plans)
        n = rng.randint(3, len(plans))  # vary edge count -> varies Merkle shape
        for idx, (tag, kind) in enumerate(plans[:n]):
            eid = f"{idx:02d}-{tag}"
            seg = f"seg-{eid}"
            src, dst = "relay-a", "relay-b"
            signer = rng.choice(("relay-a", "relay-b", "relay-c"))
            if kind == "attested":
                s.attested_edge(eid, src, dst, seg, signer)
            elif kind == "forge":
                s.add_node(src); s.add_node(dst)
                s.write_probe(seg, s.make_probe(seg))
                s.add_edge(eid, src, dst, seg, signer)
                s.sign_pathless(eid, signer, seg)
            elif kind == "badprobe":
                s.add_node(src); s.add_node(dst)
                s.write_probe(seg, s.make_probe(seg, nb_streams=5))
                s.add_edge(eid, src, dst, seg, signer)
            elif kind == "unknown":
                s.add_node(src); s.add_node(dst)
                s.write_probe(seg, s.make_probe(seg))
                s.add_edge(eid, src, dst, seg, "relay-ghost")
            elif kind == "missing":
                s.add_node(src); s.add_node(dst)
                s.write_probe(seg, s.make_probe(seg))
                s.add_edge(eid, src, dst, seg, signer)
            elif kind == "broken":
                s.add_node(src)
                s.write_probe(seg, s.make_probe(seg))
                s.add_edge(eid, src, "phantom", seg, signer)
            elif kind == "tamper":
                s.attested_edge(eid, src, dst, seg, signer)
                rec = s.make_probe(seg)
                rec["streams"][0]["packets"] = rng.randint(10**6, 10**7)
                (s.probes / f"{seg}.json").write_text(json.dumps(rec) + "\n")
        s.commit()
        actual, expected, obj = kit.run_and_expect(s)
        assert actual == expected, f"parity failed on random snapshot {i}"
        seen.update(e["status"] for e in obj["edges"])
    assert {"attested", "bad_signature", "bad_probe", "unknown_signer",
            "missing_signature", "broken_edge"} <= seen


# --------------------------------------------------------------------------- #
# Default configuration (container only)
# --------------------------------------------------------------------------- #
def test_default_configuration_sample(tmp_path: Path) -> None:
    """With no env overrides the tool reads /app/data and attests the shipped sample."""
    if APP != Path("/app"):
        pytest.skip("default paths are container-absolute")
    data = APP / "data"
    assert (data / "topology.graphml").is_file(), "shipped sample topology is missing"

    env = os.environ.copy()
    for name in ("TOPOLOGY_PATH", "PROBES_DIR", "KEYRING_PATH", "SIGS_DIR", "ATTEST_NETWORK"):
        env.pop(name, None)
    result = subprocess.run([kit.TOOL], capture_output=True, env=env, timeout=60)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    obj = json.loads(result.stdout)
    assert obj["ok"] is True, f"shipped sample did not attest clean: {obj}"
    assert obj["network"] == "relaycast-mainnet"
    assert all(e["status"] == "attested" for e in obj["edges"])
    assert len(obj["edges"]) >= 3
