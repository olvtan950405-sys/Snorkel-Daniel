# Task Explanation — Repair a Go Signed-Topology Attestation Gate

_Category: Security. Reviewer-facing; lives at the task root and is not shipped to the
agent (which sees only `instruction.md` and `/app/docs/attest-contract.md`)._

## Origin and adaptation

The idea (`ideas/6.txt`) proposes fixing a live Go **Gin** API (`/v1/probe`,
`/v1/attest`) that shells out to **FFprobe** over local MPEG-TS fixtures, resolves Go
module dependencies over the network, and reproduces a signed GraphML topology
attestation with an Ed25519-bound Merkle root. The Terminus platform requires
`allow_internet = false`, a deterministic verifier, and no runtime network or
version-sensitive tooling, so a live HTTP server, live module resolution, and a real
`ffprobe` invocation (whose JSON drifts across builds) cannot be reproduced verbatim.
This task keeps the substance of the idea — FFprobe-record validation, deterministic
canonicalization of packet metadata, Ed25519 signatures **bound to the GraphML edge
paths**, and a Merkle provenance root — and casts it in the proven house style: a subtly
broken Go CLI audited byte-for-byte against an independent Python reimplementation. The
`ffprobe` output is modeled as the already-extracted probe-record JSON it emits (the tool
validates and canonicalizes those records); everything the tool needs is Go standard
library (`crypto/ed25519`, `crypto/sha256`, `encoding/xml`, `encoding/json`), so the build
is fully offline (`GOPROXY=off`, no external modules). `openssl` supplies Ed25519 key
generation, signing, and verification for the fixtures and the oracle, exactly as the
`jwtaudit` task used `openssl` for RSA.

## Difficulty Explanation

`attestgate` reproduces the signed topology attestation for a RelayCast snapshot: it
parses the GraphML topology, validates each edge's FFprobe record, canonicalizes it to a
stable digest, verifies the relay's Ed25519 signature over the edge, and folds the
attested edges into an RFC 6962 Merkle root, printing a canonical JSON report. A
half-finished rewrite left the program **compiling but wrong** in four independent,
compounding ways:

1. `probe.go` skips two FFprobe validity rules — it never checks that `nb_streams` equals
   the number of streams, and never enforces the RelayCast rule of **exactly one video
   stream** — so malformed records are waved through instead of being `bad_probe`.
2. `canon.go` canonicalizes the packet metadata inconsistently: it emits the duration in
   whole **seconds** rather than the contract's `duration_ms` milliseconds, and leaves the
   streams in file order instead of sorting by `index`. Either alone changes the probe
   digest, so every genuine signature fails.
3. `attest.go` builds the edge attestation message from only the network, edge id,
   segment, and probe digest — it **omits the edge's `source` and `target`** — so the
   signature is not bound to the GraphML edge path.
4. `merkle.go` folds the leaves without RFC 6962 **domain separation** (no `0x00`/`0x01`
   prefixes) and splits an odd node count at `n/2` instead of the **largest power of two
   below `n`**, so the Merkle root is wrong for all but trivial trees.

The faults compound: fixing the probe rules and the canonicalization still leaves a
verifier that will not detect a retargeted edge, and a Merkle root that disagrees with the
incident report. The distinctive security rule is that a relay signature attests to a
whole **edge**, endpoints included — not merely to a segment — so a signature issued for
one hop must never verify for a different hop, and a signed edge that is silently rewired
to a new target must fail. Because the report is graded byte-for-byte, an almost-right
answer fails.

## Solution Explanation

This is fidelity to the contract (`attest-contract.md`), not reverse engineering. The
agent restores the two dropped FFprobe checks; canonicalizes the probe as the compact
key-sorted descriptor with `duration_ms` in floored milliseconds and streams sorted by
`index`, hashing it to the probe digest; builds the seven-line attestation message that
binds `relaycast-attest-v1`, the network, the edge id, the **source, the target**, the
segment, and the probe digest, and verifies the signature under the signer's registered
Ed25519 key over exactly those bytes; applies the decision rules in the contract order
(`broken_edge` → `bad_probe` → `unknown_signer` → `missing_signature` → `bad_signature` →
`attested`); folds the attested edges — ordered by edge id — into an RFC 6962 root with
domain-separated leaves/interior nodes and a largest-power-of-two split; and prints
canonical JSON (sorted keys, one trailing newline). The tool is rebuilt with `make` so
`/app/bin/attestgate` reflects the edits. All four modules must be corrected: each leaves
a distinct group of tests failing.

## Verification Explanation

The grader is black-box and never links the tool. For each case the Python kit mints
fresh Ed25519 keys (`openssl`), synthesizes a GraphML topology, FFprobe records, a signer
key ring, and per-edge signatures, runs the compiled binary, and compares its stdout
against an independent Python reimplementation of the whole contract, byte for byte —
canonicalization, digests, the attestation message, RFC 6962 Merkle folding, and every
decision rule are reimplemented in `attestkit`, while Ed25519 signing and verification are
delegated to `openssl` (the oracle reconstructs each public key from the key ring's raw
bytes, independent of the Go standard library). Because every key and signature is
synthesized per run, fixture-specific or hard-coded output cannot pass, and a randomized
parity test builds varied snapshots — attested, forged, bad-probe, unknown-signer,
missing-signature, broken, and tampered edges, with a varying edge count so the Merkle
shape changes — and asserts both byte parity and coverage of every status. A dedicated
security test signs the **endpoint-blind** message (a forger exploiting a path-blind
verifier) and asserts it is `bad_signature`; a companion test rewires a signed edge to a
new target and asserts the same — the shipped `attest.go` would accept both. Canon tests
assert that shuffled streams and a sub-second duration still attest (exercising the sort
and the millisecond normalization); probe tests assert the two restored rules; a Merkle
test asserts the root moves when an attested edge drops; determinism, canonical
formatting, edge sorting, key-ring de-duplication, and the shipped `/app/data` sample are
each asserted. The shipped tool compiles but fails these; each of the four faults alone
breaks a distinct group; the oracle passes all of them. (Locally, the oracle, the
`openssl` Ed25519 interop including the DER-reconstruction verify path, the
canonicalization, the Merkle split, and the shipped-fixture attestation were all validated
with Python 3.14 + OpenSSL 3.5; the in-container Go compile and run remain pending.)
