# Task Explanation — Repair a Go Vault Audit Stream Scrubber

_Category: Security. Reviewer-facing; lives at the task root and is not shipped to
the agent (which sees only `instruction.md` and `/app/docs/audit-contract.md`)._

## Difficulty Explanation

`vaultgate` is the sanitizer a gateway runs over a captured HashiCorp Vault
audit-device stream before forwarding it or writing a normalized audit log: a small
Go program that classifies each event by the Vault mount its request hit, redacts
the secret material that mount carries — the tokens in request headers, the issued
`client_token`/`accessor` in an event's auth object, and the secret fields in its
data payload — and re-emits the stream as one canonical JSON document. The migration
shim ships compiling but wrong, in four independent, compounding ways:

1. **Mount classification** (`classify.go`) matches raw paths, so it never folds the
   secondary mount aliases onto their primary mounts. A KV write on the `kv/` mount
   and a Transit operation on the `crypto/` mount both fall through to `unknown`, and
   because data redaction is gated on kind, their nested secret and their ciphertext
   leak in plaintext.
2. **Transit field set** (`redact.go`) recognizes only `plaintext` and `ciphertext`,
   so the `key` and `context` fields leak on genuine Transit requests.
3. **Auth credential matching** (`redact.go`) tests the data field name with an
   exact, case-sensitive `== "password" || == "token"`, so `secret_id`, `Password`,
   `mfa_passcode`, `ssh_private_key`, and every other real credential field leak.
4. **Placeholder determinism** (`redact.go`) keys the HMAC with a per-run
   `time.Now()` salt instead of the fixed device salt, so the output differs on every
   run and identical secrets do not redact identically.

The faults compound and the verdict is graded byte-for-byte, so an almost-right
scrubber still fails: folding the aliases but not completing the Transit set still
leaks key material; fixing both but leaving the clock-keyed placeholder fails
determinism and every parity check. The distinctive, easy-to-miss rules are that
redaction is **gated on classification** — the leak is not a missing redaction call
but a misread mount, so the fix is in the classifier as much as the policy — that KV
v2 nests the stored secret one level down under a second `data` key, and that the
placeholder is a *keyed* HMAC-SHA256 with a specific salt rather than a bare hash.

## Solution Explanation

This is fidelity to the contract (`audit-contract.md`), not reverse engineering. The
agent canonicalizes the path (drop one trailing slash; rewrite `kv/` → `secret/` and
`crypto/` → `transit/`) before classifying into `kv` / `auth` / `transit` / `sys` /
`unknown`; completes the Transit field set (`plaintext`, `ciphertext`, `key`,
`context`); tests auth credential fields by lower-cased substring against the
contract's needle list; and forms the placeholder as `hmac-sha256:` + the hex
HMAC-SHA256 of the value keyed with the UTF-8 bytes of `vaultgate-audit-hmac-key-v1`
so it is deterministic and identical secrets collapse to one token. Secret headers
(`x-vault-token`, `authorization`, `x-vault-wrapping-token`) and the auth
`client_token`/`accessor` are redacted on every kind; every string value inside the
nested KV `data` map is redacted on `kv`; the Transit field set only on `transit`;
the credential substrings only on `auth`; and `sys`/`unknown` data passes through.
Output is canonical JSON (sorted keys, compact separators, one trailing newline).
`main.go` and `jsonio.go` are already correct; the tool is rebuilt with `make` so
`/app/bin/vaultgate` reflects the edits.

## Verification Explanation

The grader is black-box and never links the tool. For each case the Python kit
synthesizes a capture with freshly minted secret values, runs the compiled binary,
and compares its stdout against an independent Python reimplementation of the whole
contract, byte for byte. Because every token, credential, and secret value is minted
per run, fixture-specific or hard-coded output cannot pass, and a randomized parity
test builds varied multi-event captures and asserts both byte parity and coverage of
every kind. A dedicated no-leak test places secrets in every redactable position —
including a `kv/` alias mount, a `crypto/` alias mount, the Transit `key`/`context`
fields, and mixed-case/substring auth keys that only the correct classifier and
matcher reach — and asserts none of the raw secret strings appear anywhere in the
output; each of the first three shipped faults leaves at least one of them in
plaintext. Determinism is checked two ways (repeated runs are byte-identical;
identical values share a placeholder while distinct values do not), which the
clock-keyed shipped placeholder fails. Classification (alias folding, trailing slash,
the five-way taxonomy and its counts), the full Transit field set, KV nested-map
redaction with options/metadata intact, auth substring/case handling with
non-credential fields intact, header lowercasing and multi-value arrays, the gating
of data redaction on kind, canonical formatting, the redaction count, and the shipped
`/app/fixtures` sample are each asserted. The shipped tool compiles but fails these
tests; the oracle passes all of them.
