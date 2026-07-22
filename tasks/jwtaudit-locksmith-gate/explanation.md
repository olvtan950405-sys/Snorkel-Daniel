# Task Explanation — Repair a Go JWT/JWKS Issuance Auditor

_Category: Security. Reviewer-facing; lives at the task root and is not shipped to the
agent (which sees only `instruction.md` and `/app/docs/audit-contract.md`)._

## Origin and adaptation

The idea (`ideas/5.txt`) proposes a Go JWT audit pipeline for a Gin + bbolt
"Locksmith" API that starts a live server, discovers its port with `lsof`, replays
requests, and resolves Go module dependencies over the network (proxy.golang.org,
sum.golang.org, remote git refs). The Terminus platform requires `allow_internet =
false`, a deterministic verifier, and no runtime network fetching, so the live-server
and live-module-resolution aspects cannot be reproduced verbatim. This task keeps the
substance of the idea — JWT signature verification, JWKS key-id lookup, key rotation,
and reconciliation of sealed lease records — and casts it in the proven house style: a
subtly broken Go CLI audited byte-for-byte against an independent Python
reimplementation. Everything is Go standard library (crypto/rsa, crypto/hmac,
encoding/base64, encoding/json, math/big), so the build is fully offline
(`GOPROXY=off`, no external modules), and the "encrypted lease storage" is modeled as
an HMAC-sealed lease store rather than a bbolt file.

## Difficulty Explanation

`jwtaudit` audits a Locksmith issuance snapshot: it loads the JWKS, verifies each
token against the key its `kid` names, checks the issuer and validity window, and
reconciles each sound token against a sealed lease store, then prints a canonical JSON
report. A conflicted rebase left the program broken in four independent, compounding
ways:

1. `main.go` still contains literal conflict markers, so it does not compile, and both
   sides of the conflict drop the `key_retired` and `wrong_issuer` gates and mis-order
   signature versus expiry.
2. `token.go` rebuilds the signing input by re-encoding the decoded header and payload
   (Go re-marshals maps with sorted keys), so it no longer equals the bytes the issuer
   signed and every real signature fails.
3. `verify.go` selects the primitive from the **token header's** `alg` and, on the
   `HS256` path for a key with no shared secret, falls back to the RSA public modulus
   as the HMAC key — the classic algorithm-confusion hole — and also accepts
   `alg=none`.
4. `lease.go` authenticates leases over the wrong MAC message (tab separators and a
   trailing newline the issuer never signed) with a non-constant-time compare, so
   every genuine lease is seen as forged.

The faults compound: fixing the compile and the signing input still leaves a verifier
that trusts a token's self-declared algorithm and rejects every real lease. The
distinctive security rule is that the algorithm is bound to the **key**, not to the
token header — a token that asks for `HS256` (or `none`) against an RSA key must fail
signature verification, never be verified with the attacker-chosen primitive. Because
the report is graded byte-for-byte, an almost-right answer fails.

## Solution Explanation

This is fidelity to the contract (`audit-contract.md`), not reverse engineering. The
agent resolves `main.go`'s conflict into the contract gate order (malformed →
unknown_kid → key_retired → bad_signature → wrong_issuer → expired → lease) with both
dropped gates restored; makes the signing input the header and payload segments
exactly as received; verifies under the key's registered algorithm (RSASSA-PKCS1-v1_5
/ SHA-256 for RS256 against the JWKS `(n, e)`, HMAC-SHA-256 for HS256) with no
header-driven selection and no public-key fallback; authenticates each lease over the
exact `lease <jti> <subject> <not_after>` message under HMAC-SHA-256 keyed by the lease
key, compared in constant time; reconciles leases into `no_lease` / `lease_forged` /
`lease_mismatch` / `active` and reports authentic-but-unbacked leases as sorted
`orphan_leases`; and prints canonical JSON (sorted keys, integer `now`, one trailing
newline). The tool is rebuilt with `make` so `/app/bin/jwtaudit` reflects the edits.

## Verification Explanation

The grader is black-box and never links the tool. For each case the Python kit mints
fresh RSA and HMAC keys (RSA generation and RS256 signing via `openssl`; HMAC and the
oracle's RSA-PKCS1v15 verification in pure Python), builds tokens, a sealed lease
store, and a lease key, runs the compiled binary, and compares its stdout against an
independent Python reimplementation of the whole contract, byte for byte. Because
every key and signature is synthesized per run, fixture-specific or hard-coded output
cannot pass, and a randomized parity test builds varied snapshots and asserts both
byte parity and coverage of every decision branch. A dedicated security test signs an
algorithm-confusion token (header `HS256`, RSA `kid`, HMAC-keyed by the published
modulus) and an `alg=none` token and asserts both are `bad_signature` — the shipped
`verify.go` would accept them once the signing input is fixed. A rotation test asserts
a validly signed but retired key yields `key_retired` (and that its dangling lease
becomes an orphan); a gate-ordering test confirms a retired key is reported before the
signature is even checked. Determinism, canonical formatting, the boundary expiry
(`exp == now`), `nbf`, the four lease statuses, and the shipped `/app/data` sample are
each asserted. The shipped tool does not compile; each of the four faults alone breaks
a distinct group of tests; the oracle passes all of them.
