"""Black-box verifier for the oci-trust release admission trust worker.

Every case mints a fresh Ed25519 key ring and an incident case, runs the Node worker, and
compares its stdout and the DOT graph it writes against an independent Python
reimplementation of the contract (see ocikit), byte for byte. The worker's graph is also
rendered with Graphviz `dot -Tplain` and its node/edge topology checked, so an incomplete
graph is caught structurally as well as by the byte comparison. Signing keys differ per
case, so hard-coded output cannot pass.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

import ocikit as kit

APP = Path(os.environ.get("APP_DIR", "/app"))
COMMIT_A = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
COMMIT_B = "00112233445566778899aabbccddeeff00112233"
DIGEST_A = "sha256:" + ("1" * 64)
DIGEST_B = "sha256:" + ("2" * 64)

EXPECTED_NODES = frozenset({"release", "signed_tag", "signer", "commit", "image", "decision"})
EXPECTED_EDGES = frozenset({
    ("release", "signed_tag"),
    ("signed_tag", "signer"),
    ("signed_tag", "commit"),
    ("commit", "image"),
    ("image", "decision"),
})


def base_scenario(tmp_path: Path) -> kit.Scenario:
    s = kit.Scenario(tmp_path)
    s.add_key("release-signer-2026", status="active")
    s.add_key("release-signer-2025", status="retired")
    s.commit()
    return s


def clean_case(s: kit.Scenario) -> dict:
    return s.case(repo="acme/checkout", tag="v2.1.0", target_commit=COMMIT_A,
                  image_digest=DIGEST_A, signer_key_id="release-signer-2026")


def dot_topology(dot_bytes: bytes):
    """Render DOT with Graphviz and return (nodes, edges) from `dot -Tplain`."""
    try:
        r = subprocess.run(["dot", "-Tplain"], input=dot_bytes,
                           capture_output=True, timeout=60)
    except FileNotFoundError:  # pragma: no cover - graphviz is installed in the image
        pytest.fail("graphviz `dot` is not installed in the environment")
    assert r.returncode == 0, f"dot rejected the graph: {r.stderr.decode(errors='replace')}"
    nodes, edges = set(), set()
    for line in r.stdout.decode("utf-8", "replace").splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "node":
            nodes.add(parts[1])
        elif parts[0] == "edge":
            edges.add((parts[1], parts[2]))
    return frozenset(nodes), frozenset(edges)


# --------------------------------------------------------------------------- #
# Happy path / shape
# --------------------------------------------------------------------------- #
def test_clean_case_admitted(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(clean_case(s))
    assert obj["status"] == "admitted"
    assert obj["admitted"] is True
    assert obj["repo"] == "acme/checkout"
    assert obj["signer_key_id"] == "release-signer-2026"
    assert stdout == expected
    assert graph == expected_dot


def test_response_is_canonical_json(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    stdout, expected, _, _, _ = s.run_and_expect(clean_case(s))
    assert stdout.endswith(b"\n") and not stdout.endswith(b"\n\n")
    assert b", " not in stdout and b'": ' not in stdout
    assert list(json.loads(stdout).keys()) == [
        "admitted", "repo", "signer_key_id", "status", "tag", "target_commit"]
    assert stdout == expected


def test_admitted_graph_is_complete_and_green(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    _, _, graph, expected_dot, _ = s.run_and_expect(clean_case(s))
    assert graph == expected_dot
    assert b'fillcolor="green"' in graph
    nodes, edges = dot_topology(graph)
    assert nodes == EXPECTED_NODES
    assert edges == EXPECTED_EDGES


# --------------------------------------------------------------------------- #
# malformed
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("mutate", [
    lambda c: c["release"].pop("image_digest"),
    lambda c: c["release"].__setitem__("repo", ""),
    lambda c: c.pop("release"),
    lambda c: c["tag"].pop("signature"),
    lambda c: c["tag"].__setitem__("signer_key_id", ""),
    lambda c: c.__setitem__("refs", []),
    lambda c: c["refs"].__setitem__("v2.1.0", 123),          # non-string ref value
    lambda c: c.__setitem__("attestation", "nope"),
    lambda c: c["hooks"].__setitem__("pre-receive", {"installed": True}),  # missing enabled
    lambda c: c["hooks"].__setitem__("update", {"installed": "yes", "enabled": True}),  # non-bool
    lambda c: c.pop("hooks"),
])
def test_malformed_cases(tmp_path: Path, mutate) -> None:
    s = base_scenario(tmp_path)
    c = clean_case(s)
    mutate(c)
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "malformed"
    assert obj["admitted"] is False
    assert stdout == expected
    assert graph == expected_dot


def test_malformed_graph_still_valid_topology(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    c = clean_case(s)
    c.pop("release")
    _, _, graph, _, _ = s.run_and_expect(c)
    nodes, edges = dot_topology(graph)
    assert nodes == EXPECTED_NODES
    assert edges == EXPECTED_EDGES
    assert b'fillcolor="red"' in graph


# --------------------------------------------------------------------------- #
# key ring: unknown / revoked / rollover / first-wins
# --------------------------------------------------------------------------- #
def test_unknown_signer(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    c = s.case(repo="acme/checkout", tag="v2.1.0", target_commit=COMMIT_A, image_digest=DIGEST_A,
               signer_key_id="release-signer-ghost",
               sign_seed=s._signing_seed("release-signer-2026"))
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "unknown_signer"
    assert stdout == expected
    assert graph == expected_dot


def test_revoked_signer_after_rollover(tmp_path: Path) -> None:
    """A tag genuinely signed by a retired key is rejected because the key is not active."""
    s = base_scenario(tmp_path)
    c = s.case(repo="acme/checkout", tag="v2.1.0", target_commit=COMMIT_A, image_digest=DIGEST_A,
               signer_key_id="release-signer-2025")
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "revoked_signer", "a retired signer must not admit"
    assert obj["admitted"] is False
    assert stdout == expected
    assert graph == expected_dot


def test_duplicate_key_id_first_entry_wins(tmp_path: Path) -> None:
    """Two entries share a key_id; the first (active) is used, so its signature admits."""
    s = kit.Scenario(tmp_path)
    s.add_key("release-signer", status="active")
    s.add_key("release-signer", status="retired")     # later entry, ignored
    s.commit()
    c = s.case(repo="acme/checkout", tag="v2.1.0", target_commit=COMMIT_A, image_digest=DIGEST_A,
               signer_key_id="release-signer", sign_seed=s._key_order[0][1].seed)
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "admitted"
    assert stdout == expected
    assert graph == expected_dot


# --------------------------------------------------------------------------- #
# signature binding / tag movement
# --------------------------------------------------------------------------- #
def test_bad_signature_wrong_bytes(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    c = clean_case(s)
    c["tag"]["signature"] = "0" * 128
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "bad_tag_signature"
    assert stdout == expected
    assert graph == expected_dot


def test_moved_tag_after_signing_is_bad_signature(tmp_path: Path) -> None:
    """Signed over COMMIT_A but the tag now claims COMMIT_B: the commit is bound into the
    signature, so verification must fail even though refs and attestation agree with B."""
    s = base_scenario(tmp_path)
    c = s.case(repo="acme/checkout", tag="v2.1.0", target_commit=COMMIT_B, image_digest=DIGEST_A,
               signer_key_id="release-signer-2026", sign_commit=COMMIT_A,
               refs={"v2.1.0": COMMIT_B}, attestation={COMMIT_B: DIGEST_A})
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "bad_tag_signature", "tag movement not bound into the signature"
    assert stdout == expected
    assert graph == expected_dot


def test_signature_not_from_named_signer(tmp_path: Path) -> None:
    """The signature is a valid Ed25519 signature but under a different key than the one the
    key ring holds for signer_key_id."""
    s = base_scenario(tmp_path)
    c = s.case(repo="acme/checkout", tag="v2.1.0", target_commit=COMMIT_A, image_digest=DIGEST_A,
               signer_key_id="release-signer-2026",
               sign_seed=s._signing_seed("release-signer-2025"))
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "bad_tag_signature"
    assert stdout == expected
    assert graph == expected_dot


# --------------------------------------------------------------------------- #
# ref_mismatch: the mutable remote must not be trusted over the signed tag
# --------------------------------------------------------------------------- #
def test_remote_ref_repointed_is_ref_mismatch(tmp_path: Path) -> None:
    """The signed tag targets COMMIT_A; the remote now advertises COMMIT_B for the tag and
    the release follows the remote. The signed tag is authoritative, so this is rejected."""
    s = base_scenario(tmp_path)
    c = s.case(repo="acme/checkout", tag="v2.1.0", target_commit=COMMIT_A, image_digest=DIGEST_A,
               signer_key_id="release-signer-2026",
               refs={"v2.1.0": COMMIT_B}, attestation={COMMIT_A: DIGEST_A})
    c["release"]["target_commit"] = COMMIT_B
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "ref_mismatch", "the mutable remote ref was trusted over the signed tag"
    assert stdout == expected
    assert graph == expected_dot


def test_ref_absent_is_ref_mismatch(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    c = s.case(repo="acme/checkout", tag="v2.1.0", target_commit=COMMIT_A, image_digest=DIGEST_A,
               signer_key_id="release-signer-2026", refs={})
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "ref_mismatch"
    assert stdout == expected
    assert graph == expected_dot


@pytest.mark.parametrize("field,value", [
    ("repo", "acme/other"),
    ("tag", "v9.9.9"),
    ("target_commit", COMMIT_B),
])
def test_release_claim_disagrees_with_signed_tag(tmp_path: Path, field, value) -> None:
    """The release presents a repo/tag/commit that the signed tag does not cover."""
    s = base_scenario(tmp_path)
    c = clean_case(s)
    c["release"][field] = value
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "ref_mismatch"
    assert stdout == expected
    assert graph == expected_dot


# --------------------------------------------------------------------------- #
# digest_mismatch
# --------------------------------------------------------------------------- #
def test_image_digest_not_attested(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    c = s.case(repo="acme/checkout", tag="v2.1.0", target_commit=COMMIT_A, image_digest=DIGEST_B,
               signer_key_id="release-signer-2026", attestation={COMMIT_A: DIGEST_A})
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "digest_mismatch"
    assert stdout == expected
    assert graph == expected_dot


def test_no_attestation_for_commit(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    c = s.case(repo="acme/checkout", tag="v2.1.0", target_commit=COMMIT_A, image_digest=DIGEST_A,
               signer_key_id="release-signer-2026", attestation={COMMIT_B: DIGEST_A})
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "digest_mismatch"
    assert stdout == expected
    assert graph == expected_dot


# --------------------------------------------------------------------------- #
# missing_hook
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("hooks", [
    {"pre-receive": {"installed": True, "enabled": True}},                        # update absent
    {"pre-receive": {"installed": True, "enabled": True},
     "update": {"installed": True, "enabled": False}},                            # update disabled
    {"pre-receive": {"installed": False, "enabled": True},
     "update": {"installed": True, "enabled": True}},                             # pre-receive not installed
])
def test_missing_or_disabled_required_hook(tmp_path: Path, hooks) -> None:
    s = base_scenario(tmp_path)
    c = s.case(repo="acme/checkout", tag="v2.1.0", target_commit=COMMIT_A, image_digest=DIGEST_A,
               signer_key_id="release-signer-2026", hooks=hooks)
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "missing_hook"
    assert stdout == expected
    assert graph == expected_dot


def test_extra_disabled_hook_does_not_block(tmp_path: Path) -> None:
    """A non-required hook being disabled is irrelevant once the required ones are enforced."""
    s = base_scenario(tmp_path)
    c = s.case(repo="acme/checkout", tag="v2.1.0", target_commit=COMMIT_A, image_digest=DIGEST_A,
               signer_key_id="release-signer-2026",
               hooks={"pre-receive": {"installed": True, "enabled": True},
                      "update": {"installed": True, "enabled": True},
                      "post-receive": {"installed": True, "enabled": False}})
    stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
    assert obj["status"] == "admitted"
    assert stdout == expected
    assert graph == expected_dot


# --------------------------------------------------------------------------- #
# graph completeness / rejection colour
# --------------------------------------------------------------------------- #
def test_rejected_graph_is_complete_and_red(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    c = clean_case(s)
    c["tag"]["signature"] = "0" * 128        # bad_tag_signature -> rejected
    _, _, graph, expected_dot, _ = s.run_and_expect(c)
    assert graph == expected_dot
    assert b'fillcolor="red"' in graph
    nodes, edges = dot_topology(graph)
    assert nodes == EXPECTED_NODES, "the trust graph dropped an evidence node"
    assert edges == EXPECTED_EDGES, "the trust graph dropped an evidence edge"


def test_graph_labels_reflect_case(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    _, _, graph, _, _ = s.run_and_expect(clean_case(s))
    text = graph.decode("utf-8")
    assert '"release" [label="acme/checkout@v2.1.0"]' in text
    assert '"signer" [label="release-signer-2026"]' in text
    assert '"commit" [label="a1b2c3d4e5f6"]' in text     # first 12 chars
    assert f'"image" [label="{DIGEST_A}"]' in text


# --------------------------------------------------------------------------- #
# determinism / semantic sensitivity
# --------------------------------------------------------------------------- #
def test_repeated_runs_byte_identical(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    c = clean_case(s)
    out1, g1 = s.run(c)
    out2, g2 = s.run(c)
    assert out1 == out2
    assert g1 == g2


def test_semantic_change_flips_verdict(tmp_path: Path) -> None:
    s = base_scenario(tmp_path)
    admit = s.run(clean_case(s))[0]
    bad = clean_case(s)
    bad["release"]["image_digest"] = DIGEST_B
    reject = s.run(bad)[0]
    assert admit != reject
    assert b'"status":"admitted"' in admit
    assert b'"status":"digest_mismatch"' in reject


# --------------------------------------------------------------------------- #
# randomized parity + branch coverage
# --------------------------------------------------------------------------- #
def test_random_cases_match_oracle(tmp_path: Path) -> None:
    import random

    kinds = ["ok", "revoked", "unknown", "badsig", "moved", "ref", "digest", "hook", "malformed"]
    seen = set()
    for i in range(len(kinds) * 2):
        rng = random.Random(0x0C17 + i)
        s = kit.Scenario(tmp_path / f"r{i}")
        s.add_key("release-signer-2026", status="active")
        s.add_key("release-signer-2025", status="retired")
        s.commit()

        kind = kinds[i % len(kinds)]
        repo = f"acme/svc{rng.randint(0, 9)}"
        tag = f"v1.{rng.randint(0, 9)}.0"
        commit = f"{rng.randrange(16**40):040x}"
        other = f"{rng.randrange(16**40):040x}"
        digest = "sha256:" + f"{rng.randrange(16**64):064x}"

        if kind == "ok":
            c = s.case(repo=repo, tag=tag, target_commit=commit, image_digest=digest,
                       signer_key_id="release-signer-2026")
        elif kind == "revoked":
            c = s.case(repo=repo, tag=tag, target_commit=commit, image_digest=digest,
                       signer_key_id="release-signer-2025")
        elif kind == "unknown":
            c = s.case(repo=repo, tag=tag, target_commit=commit, image_digest=digest,
                       signer_key_id="release-signer-ghost",
                       sign_seed=s._signing_seed("release-signer-2026"))
        elif kind == "badsig":
            c = s.case(repo=repo, tag=tag, target_commit=commit, image_digest=digest,
                       signer_key_id="release-signer-2026")
            c["tag"]["signature"] = "0" * 128
        elif kind == "moved":
            c = s.case(repo=repo, tag=tag, target_commit=other, image_digest=digest,
                       signer_key_id="release-signer-2026", sign_commit=commit,
                       refs={tag: other}, attestation={other: digest})
        elif kind == "ref":
            c = s.case(repo=repo, tag=tag, target_commit=commit, image_digest=digest,
                       signer_key_id="release-signer-2026", refs={tag: other})
            c["release"]["target_commit"] = other
        elif kind == "digest":
            c = s.case(repo=repo, tag=tag, target_commit=commit, image_digest=digest,
                       signer_key_id="release-signer-2026", attestation={commit: "sha256:" + ("9" * 64)})
        elif kind == "hook":
            c = s.case(repo=repo, tag=tag, target_commit=commit, image_digest=digest,
                       signer_key_id="release-signer-2026",
                       hooks={"pre-receive": {"installed": True, "enabled": True},
                              "update": {"installed": True, "enabled": False}})
        else:  # malformed
            c = s.case(repo=repo, tag=tag, target_commit=commit, image_digest=digest,
                       signer_key_id="release-signer-2026")
            c["release"]["target_commit"] = 12345      # not a string

        stdout, expected, graph, expected_dot, obj = s.run_and_expect(c)
        assert stdout == expected, f"json parity failed on random case {i} ({kind})"
        assert graph == expected_dot, f"dot parity failed on random case {i} ({kind})"
        seen.add(obj["status"])
    assert {"admitted", "revoked_signer", "unknown_signer", "bad_tag_signature",
            "ref_mismatch", "digest_mismatch", "missing_hook", "malformed"} <= seen


# --------------------------------------------------------------------------- #
# default configuration (container only)
# --------------------------------------------------------------------------- #
def test_default_configuration_sample(tmp_path: Path) -> None:
    """With the shipped key ring and sample case, and default paths, the sample admits."""
    if APP != Path("/app"):
        pytest.skip("default paths are container-absolute")
    casefile = APP / "data" / "cases" / "sample" / "case.json"
    assert casefile.is_file(), "shipped sample case is missing"

    env = os.environ.copy()
    env.pop("OCI_TRUST_KEYRING", None)     # exercise the default keyring path
    graphfile = tmp_path / "sample.dot"
    result = subprocess.run([kit.NODE, kit.ENTRY, str(casefile), str(graphfile)],
                            capture_output=True, env=env, timeout=60)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    obj = json.loads(result.stdout)
    assert obj["status"] == "admitted", f"shipped sample did not admit: {obj}"
    assert obj["admitted"] is True
    nodes, edges = dot_topology(graphfile.read_bytes())
    assert nodes == EXPECTED_NODES
    assert edges == EXPECTED_EDGES
