# Task Explanation — Repair a C Firmware-Update Verifier

_Category: Security. Reviewer-facing; lives at the task root and is not shipped to
the agent (which sees only `instruction.md` and `/app/docs/verify-contract.md`)._

## Difficulty Explanation

`fwverify` is the gate a fleet controller runs before pushing a firmware update:
a small C program that confirms an update bundle's manifest was signed by a
trusted release key, that no bundle file still carries unresolved merge markers,
that every component image matches the SHA-256 and size the manifest pins, and
that the update is a legal forward step for the target device (no rollback, and
the device is at or above the update's `min_from` floor). A conflicted rebase left
the program broken in four independent, compounding ways: `main.c` still contains
literal conflict markers, so it does not compile, and both sides of the conflict
drop the component and version stages entirely; the manifest parser rebuilds the
signed payload off by one line (it includes the signature line), so every
signature fails; the component hasher builds a `sha256sum <path>` command string
with `popen`, which is a classic shell-injection hole when the manifest names a
malicious path; and the version comparison uses `strcmp`, so `10.0.0` sorts below
`9.0.0` and a firmware rollback slips through. The faults compound — resolving the
merge and the payload bug still leaves a verifier that mis-orders versions and is
injectable — and the verdict is graded byte-for-byte, so an almost-right answer
fails. The stack is deliberately unforgiving for a model: hand-written C with
`fork`/`execvp` process plumbing, `openssl pkeyutl` Ed25519 verification, Git-LFS-
style digest pinning, a bespoke rollback rule buried among ordinary checks, and a
canonical-JSON contract.

## Solution Explanation

This is fidelity to the runbook (`verify-contract.md`), not reverse engineering.
The agent resolves `main.c`'s conflict into the contract's gate order
(manifest present → parses → signature → conflict markers → components → version)
and restores the component and version stages with the right field population;
fixes the parser so the signed payload is exactly the lines before the signature
line; verifies the Ed25519 signature against the named key in
`/app/data/maintainers`; scans every bundle file for conflict markers; hashes each
component with `sha256sum` invoked through an `argv` exec (never a shell) and
checks its digest and size against the manifest; compares versions numerically,
field by field, enforcing both the strict-newer and `min_from` rules; and prints
canonical JSON (sorted keys, compact separators, one trailing newline). The tool
is rebuilt with `make` so `/app/bin/fwverify` reflects the edits.

## Verification Explanation

The grader is black-box and never links the tool. For each case the Python kit
mints a fresh release key pair, component images, a device state, and a signed
manifest; runs the compiled binary; and compares its stdout against an independent
Python reimplementation of the whole contract, byte for byte. Because every key,
digest, and version is synthesized per run, fixture-specific or hard-coded output
cannot pass, and a randomized parity test builds varied bundles and asserts both
byte parity and coverage of every decision branch (`verified`,
`signature_invalid`, `conflict_markers`, `component_mismatch`, `version_rejected`,
plus `manifest_missing`/`malformed_manifest`). A dedicated security test signs a
bundle whose component path carries a shell payload and asserts the sentinel file
is never created — the shipped `popen`-based hasher would create it. Determinism,
canonical formatting, the four component statuses (`ok`, `sha_mismatch`,
`size_mismatch`, `missing`), numeric version ordering (10 over 9, rollback,
equal-version, floor), and the shipped default `/app/data` sample bundle are each
asserted. The shipped tool does not compile; each of the four faults alone breaks
a distinct group of tests; the oracle passes all of them.
