# Task Explanation — Repair a Go Release-Promotion Verifier

_Category: Security. Reviewer-facing; lives at the task root and is not shipped to
the agent (which sees only `instruction.md` and `/app/docs/promote-contract.md`)._

## Difficulty Explanation

`provgate` is the gate a release pipeline runs before promoting a build from
staging to production: a small Go program that confirms a build's provenance
attestation was signed by a trusted release key, that the attestation names a
builder on the org's allowlist, that no bundle file still carries unresolved merge
markers, that every artifact matches the SHA-256 and size the provenance pins, and
that the promotion is a legal forward step (no rollback, and production is at or
above the release's `min_promoted` floor). A conflicted rebase left the program
broken in four independent, compounding ways: `main.go` still contains literal
conflict markers, so it does not compile, and both sides of the conflict drop the
builder-allowlist, artifact, and version stages entirely; the provenance parser
rebuilds the signed payload off by one line (it includes the signature line), so
every signature fails; the artifact hasher builds a `sh -c "sha256sum " + path`
command string, which is a classic shell-injection hole when the provenance names a
malicious path; and the version comparison uses `strings.Compare`, so `10.0.0`
sorts below `9.0.0` and a promotion rollback slips through. The faults compound —
resolving the merge and the payload bug still leaves a verifier that mis-orders
versions, is injectable, and never consults the builder allowlist — and the verdict
is graded byte-for-byte, so an almost-right answer fails. The distinctive rule is
the builder allowlist: a **validly signed** provenance from a builder that is not
on the allowlist must still be rejected (`untrusted_builder`), a SLSA trust
distinction (who signed vs. which build system is permitted) that is easy to miss
among the ordinary signature/hash/version checks.

## Solution Explanation

This is fidelity to the runbook (`promote-contract.md`), not reverse engineering.
The agent resolves `main.go`'s conflict into the contract's gate order (provenance
present → parses → signature → builder allowlist → conflict markers → artifacts →
version) and restores the builder, artifact, and version stages with the right
field population; fixes the parser so the signed payload is exactly the lines
before the signature line; verifies the Ed25519 signature (Go's `crypto/ed25519`
over the PKIX public key in `/app/data/keystore`); checks the parsed `builder`
against the allowlist in `/app/data/allowed-builders`; scans every bundle file for
conflict markers; hashes each artifact with `sha256sum` invoked through an `argv`
exec (never a shell) and checks its digest and size against the provenance;
compares versions numerically, field by field, enforcing both the strict-newer and
`min_promoted` rules; and prints canonical JSON (sorted keys, compact separators,
one trailing newline). The tool is rebuilt with `make` so `/app/bin/provgate`
reflects the edits.

## Verification Explanation

The grader is black-box and never links the tool. For each case the Python kit
mints a fresh release key pair, artifact files, a builder allowlist, a production
state, and a signed provenance; runs the compiled binary; and compares its stdout
against an independent Python reimplementation of the whole contract, byte for
byte. Because every key, digest, and version is synthesized per run, fixture-
specific or hard-coded output cannot pass, and a randomized parity test builds
varied bundles and asserts both byte parity and coverage of every decision branch
(`verified`, `signature_invalid`, `untrusted_builder`, `conflict_markers`,
`artifact_mismatch`, `version_rejected`, plus `provenance_missing`/
`malformed_provenance`). A dedicated security test signs a provenance whose artifact
path carries a shell payload and asserts the sentinel file is never created — the
shipped `sh -c` hasher would create it. A builder-allowlist test signs a bundle
from a rogue builder and asserts it is rejected even though the signature is valid;
a gate-ordering test confirms an invalid signature is reported before the builder
gate. Determinism, canonical formatting, the four artifact statuses (`ok`,
`sha_mismatch`, `size_mismatch`, `missing`), numeric version ordering (10 over 9,
rollback, equal-version, floor), and the shipped default `/app/data` sample bundle
are each asserted. The shipped tool does not compile; each of the four faults alone
breaks a distinct group of tests; the oracle passes all of them.
