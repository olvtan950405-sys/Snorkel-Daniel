# Task Explanation — Repair a Lua Release-Verification Endpoint

_Category: Security. Reviewer-facing; lives at the task root and is not shipped to
the agent (which sees only `instruction.md` and `/app/docs/verify-contract.md`)._

## Difficulty Explanation

`verifyd` is the pre-deployment gate for a model-serving stack: an HTTP service
(`POST /verify-lock`) that, before a signed release bundle rolls out, must confirm
the `deps.lock` was signed by a trusted maintainer, that no bundle file still
carries unresolved merge-conflict markers, and that the git ref and Git-LFS model
artifacts the lockfile pins match a local mirror of the upstream (Hugging Face-style)
repository. A conflicted rebase left the Lua service broken in four independent,
compounding ways: the `/verify-lock` handler still contains literal conflict
markers so the module will not even load; the lockfile parser reconstructs the
signed payload off by one line (it includes the signature line), so every
signature fails; the exec helper builds shell command strings by concatenating
untrusted lockfile values, which is a command-injection hole; and the artifact
check trusts the LFS pointer blob without ever hashing the stored object, so a
swapped-out weight file passes. The faults compound — fixing the syntax error and
the payload bug still leaves a service that green-lights tampered artifacts and is
shell-injectable — and the output is graded byte-for-byte, so a verdict that is
"almost right" fails. The stack is deliberately off the beaten path for frontier
models: Lua with luasocket, the Git-LFS pointer format, `openssl pkeyutl` Ed25519
verification, correct POSIX-safe argument passing, and a canonical-JSON contract.

## Solution Explanation

This is fidelity to the runbook (`verify-contract.md`), not reverse engineering.
The agent resolves the handler's merge conflict into the contract's gate order
(lockfile present → parseable → signature → conflict markers → ref → artifacts),
populating only the fields each reached gate defines; fixes the parser so the
signed payload is exactly the lines before the `signature` line; verifies the
detached Ed25519 signature against the named maintainer key in the trust store;
scans every bundle file for conflict markers; resolves the pinned ref against the
bare remote with `git ls-remote` and reads each pinned LFS pointer with
`git cat-file`, then hashes the stored object with `sha256sum` and checks it
against the pinned oid and size; and passes every lockfile-supplied path and ref
to `git`/`openssl` as individually quoted arguments so a malicious path cannot be
interpreted by a shell. The response is serialized as canonical JSON (recursively
sorted keys, compact separators, one trailing newline), so identical inputs
always produce identical bytes. The service stays interpreted and runnable exactly
as `/app/bin/verifyd`; there is no build step.

## Verification Explanation

The grader is black-box and never imports the service. For each case the Python
kit mints a fresh maintainer key pair, a bare upstream git remote holding LFS
pointer blobs, an LFS object store, and a signed bundle; launches the compiled Lua
service over HTTP with the fixture wired in through environment variables; and
compares the response against an independent Python reimplementation of the whole
contract, byte for byte. Because every key, commit id, and object hash is
synthesized per run, fixture-specific or hard-coded outputs cannot pass, and a
randomized parity test builds a dozen varied releases and asserts both byte parity
and coverage of every decision branch (`verified`, `signature_invalid`,
`conflict_markers`, `ref_mismatch`, `artifact_mismatch`). A dedicated security test
signs a bundle whose artifact path carries a shell payload and asserts the sentinel
file is never created — the shipped, string-interpolating helper would create it.
Determinism, canonical formatting, the four artifact statuses (`ok`,
`pointer_mismatch`, `object_mismatch`, `object_missing`), the gate precedence, and
the shipped default `/app/data` sample bundle are each asserted. The shipped
service fails every case (it does not load); each of the four faults alone breaks a
distinct group of tests; the oracle passes all of them.
