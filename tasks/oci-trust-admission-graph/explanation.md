# Task Explanation — Harden a Node OCI Release-Admission Trust Worker with Graphviz Evidence

_Category: Security. Reviewer-facing; lives at the task root and is not shipped to the
agent (which sees only `instruction.md` and `/app/docs/trust-contract.md`)._

## Origin and adaptation

The idea (`ideas/8.txt`) proposes triaging a release incident where a Fastify OCI
admission API accepts a forged container spec after its JavaScript background verifier
follows an unsigned remote tag: the worker must validate signed Git tags and release
artifact digests, enforce repository hooks, and render the trust decision with Graphviz,
verified by comparing deterministic CLI snapshots of the worker and `dot` output against
expected outcomes. The Terminus platform requires `allow_internet = false`, a deterministic
verifier, and no live server or runtime web fetch, so the cloud-hosted Hugging Face corpus
(`terminal-bench/oci-trust-incident-corpus`) is instead **mirrored into the image at build
time** and read from the local filesystem — the worker never touches the network. The rest
of the idea's substance is preserved and cast in the proven house style: a subtly broken
CLI (`oci-trust`) that reproduces the admission endpoint's decision for one incident case,
graded byte-for-byte against an independent Python reimplementation, plus a Graphviz DOT
trust graph graded byte-for-byte and structurally through `dot -Tplain`.

The signed tag is a real Ed25519-signed object: the worker verifies it with the Node
standard-library `crypto` Ed25519, and the grader signs and verifies with a pure-Python
RFC 8032 reference implementation (no third-party crypto dependency), so the two
interoperate. Everything the worker needs is the Node standard library; the build is fully
offline.

## Difficulty Explanation

`oci-trust` decides whether one candidate container release may be admitted: it validates
the case shape, looks up the signer key, checks the key is still active, verifies the
Ed25519 tag signature over the exact signed tag, checks that the mutable remote ref and the
release claim agree with the signed target commit, checks the image digest against the
attestation, and requires the server-side hooks — printing a canonical JSON decision and
writing a fixed-topology Graphviz trust graph. A half-finished rewrite left the program
**running but wrong** in five independent, compounding ways:

1. `canonical.js` builds the signed tag string from the repo, tag, and signer id **but
   omits the target commit**, so the signature is not bound to the commit — a tag moved to
   a different commit after signing still verifies.
2. `keyring.js` looks the key up by `signer_key_id` but **ignores the `status` column**, so
   a retired/revoked key that survived a rollover is treated as active and still admits.
3. `verifier.js` **follows the mutable remote ref**: it checks the release's commit against
   what the remote advertises instead of against the signed tag's target commit (and skips
   the repo/tag agreement), so a re-pointed remote tag is admitted.
4. `hooks.js` **returns true unconditionally**, so a repository with a missing or disabled
   required server-side hook is treated as enforced.
5. `graph.js` emits a graph that **drops the signer node and two evidence edges**, so the
   rendered trust evidence is incomplete.

The faults compound: the canonical-binding bug breaks the signature over every genuine tag,
so the shipped worker returns `bad_tag_signature` for almost every case and masks the other
four faults until it is fixed; and fixing four of the five still leaves a gate that admits a
rolled-over key, a re-pointed tag, an unattested image, an unenforced repository, or a graph
missing its evidence. Because both the decision and the graph are graded byte-for-byte, an
almost-right answer fails.

## Solution Explanation

This is fidelity to the contract (`trust-contract.md`), not reverse engineering. The agent
binds the target commit into the five-line canonical tag string; verifies the tag's
Ed25519 signature over exactly those bytes under the signer's public key; treats a key as
usable only while its `status` is `active`; requires the release repo/tag/commit and the
remote ref to all equal the signed target commit (trusting the signed tag, never the mutable
remote); requires the release image digest to equal the digest attested for the signed
commit; requires the `pre-receive` and `update` hooks to be installed and enabled; applies
the decision rules in the contract order; prints canonical JSON (sorted keys, one trailing
newline); and writes the full six-node, five-edge trust graph with labels and colour fixed
by the contract. `make` (`node --check`) checks the tree so a syntax error is caught. All
five modules must be corrected: each leaves a distinct group of tests failing.

## Verification Explanation

The grader is black-box and never includes the Node worker. For each case the Python kit
synthesizes a fresh Ed25519 key ring and an incident case, runs
`node /app/bin/oci-trust.js <case> <graph>`, and compares the tool's stdout and the DOT
graph it writes against an independent Python reimplementation of the whole contract, byte
for byte — the canonical tag string, the Ed25519 verification, every decision rule, the
canonical JSON, and the exact DOT are all reimplemented in `ocikit`. Signing keys are minted
per case, so fixture-specific or hard-coded output cannot pass. The worker's graph is
additionally rendered with Graphviz `dot -Tplain` and its node/edge topology checked against
the expected six nodes and five edges, so an incomplete graph is caught structurally as well
as by the byte comparison. Dedicated security tests assert that a retired key with a valid
signature is `revoked_signer`; that a tag moved after signing, and a signature made under a
different key, is `bad_tag_signature`; that a re-pointed remote ref, an absent ref, and a
release claiming a different repo/tag/commit are all `ref_mismatch`; that an unattested or
mismatched image digest is `digest_mismatch`; that a missing, uninstalled, or disabled
required hook is `missing_hook` while an extra disabled hook is irrelevant; and that the key
ring's first entry wins on a duplicate id. A randomized parity pass cycles every decision
kind and asserts both stdout and graph byte parity with full status coverage, and a
determinism/semantic-sensitivity pair rounds it out.

The shipped worker runs but fails these; each of the five faults alone breaks a distinct
group. Locally (Node 24 worker driven by the independent Python 3.14 kit), the fixed
implementation passes every case with byte-exact stdout **and** byte-exact DOT, and the
Node-native ↔ pure-Python Ed25519 interoperation is confirmed (Python-signed tags verify in
Node and a correct case admits); the shipped buggy worker fails all of them. The
`dot -Tplain` topology assertions and the in-container `make` lint were validated by
construction against the byte-identical oracle DOT; the in-container Graphviz render remains
the one step pending (no `dot` binary on the authoring machine — the DOT emitted is standard
Graphviz and byte-identical to the oracle's).
