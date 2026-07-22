# Task Explanation — Repair a Go MLflow Secret Scrubber

_Category: Security. Reviewer-facing; lives at the task root and is not shipped to
the agent (which sees only `instruction.md` and `/app/docs/scrubber-contract.md`)._

## Difficulty Explanation

`mlgate` is the sanitizer a gateway runs over a captured MLflow Tracking REST stream
before forwarding it or writing a normalized request log: a small Go program that
classifies each request by its MLflow endpoint, redacts the secret material that
endpoint carries — bearer tokens and API keys in headers, the signature and
credential parameters on presigned artifact URLs, and the values of sensitive run
tags — and re-emits the stream as one canonical JSON document. The migration shim
ships compiling but wrong, in four independent, compounding ways:

1. **Endpoint classification** (`classify.go`) matches raw paths, so it never folds
   MLflow's `preview` route onto the GA route and never tolerates a trailing slash.
   A `preview` artifact request falls through to `unknown` and a `preview`/trailing
   `set-tag` to `generic`, and because redaction is gated on kind, their presigned
   parameters and tag secrets leak in plaintext.
2. **Presigned parameter set** (`redact.go`) recognizes only `x-amz-signature` and
   `signature`, so `x-amz-credential`, `x-amz-security-token`, the Azure SAS `sig`,
   `awsaccesskeyid`, and the GCS variants all leak on genuine artifact requests.
3. **Tag sensitivity** (`redact.go`) tests the key with an exact, case-sensitive
   `== "password" || == "token"`, so `db_password`, `AccessToken`, `api_key`, and
   every other real sensitive-tag name leak.
4. **Placeholder determinism** (`redact.go`) builds the redaction token from
   `time.Now()`, so the output is different on every run and identical secrets do
   not redact identically.

The faults compound and the verdict is graded byte-for-byte, so an almost-right
scrubber still fails: fixing classification but not the parameter set still leaks
credentials; fixing both but leaving the clock-based placeholder fails determinism
and every parity check. The distinctive, easy-to-miss rule is that redaction is
**gated on classification** — the leak is not a missing redaction call but a
misread endpoint, so the fix is in the parser as much as the policy — combined with
the breadth of the presigned-parameter vocabulary (AWS SigV4, Azure SAS, GCS) and
the substring/case handling of tag keys.

## Solution Explanation

This is fidelity to the contract (`scrubber-contract.md`), not reverse engineering.
The agent canonicalizes the path (drop one trailing slash; rewrite
`/api/2.0/preview/mlflow-artifacts` → `/api/2.0/mlflow-artifacts` and
`/api/2.0/preview/mlflow` → `/api/2.0/mlflow`) before classifying into
`artifact` / `tag` / `generic` / `unknown`; completes the presigned-parameter set;
tests tag keys by lower-cased substring against the contract's needle list; and
forms the placeholder as `<REDACTED:` + first 12 hex of `SHA-256(value)` + `>` so it
is deterministic and identical secrets collapse to one token. Secret headers
(`authorization`, `x-api-key`, `x-mlflow-token`) are redacted on every kind
including `unknown`; presigned parameters only on `artifact`; tag values only on
`tag`. Output is canonical JSON (sorted keys, compact separators, `<`/`>` emitted
literally, one trailing newline). `main.go` and `jsonio.go` are already correct; the
tool is rebuilt with `make` so `/app/bin/mlgate` reflects the edits.

## Verification Explanation

The grader is black-box and never links the tool. For each case the Python kit
synthesizes a capture with freshly minted secret values, runs the compiled binary,
and compares its stdout against an independent Python reimplementation of the whole
contract, byte for byte. Because every token, signature, and tag value is minted per
run, fixture-specific or hard-coded output cannot pass, and a randomized parity test
builds varied multi-request captures and asserts both byte parity and coverage of
every kind. A dedicated no-leak test places secrets in every redactable position —
including a `preview` artifact parameter and a mixed-case tag key that only the
correct classifier and matcher reach — and asserts none of the raw secret strings
appear anywhere in the output; each of the four shipped faults leaves at least one of
them in plaintext. Determinism is checked two ways (repeated runs are byte-identical;
identical values share a placeholder while distinct values do not), which the
clock-based shipped placeholder fails. Classification (preview folding, trailing
slash, the four-way taxonomy and its counts), the full presigned-parameter set, tag
substring/case handling with metrics and params left intact, header lowercasing,
canonical formatting, the redaction count, and the shipped `/app/fixtures` sample are
each asserted. The shipped tool compiles but fails these tests; the oracle passes
all of them.
