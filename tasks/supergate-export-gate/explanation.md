# supergate-export-gate — reviewer notes

Reviewer-facing. Not shipped to the agent.

## What the task is

`supergate` is a TypeScript worker that decides which Apache Superset dashboard
exports to approve. It:

1. reduces a DuckDB-read audit-log CSV to one summary per export request,
2. resolves the trusted export policy from a mirror of the release repository's
   policy pack (`/app/remote/policy-pack`),
3. verifies the Git LFS thumbnails (`/app/data/thumbnails` pointers ->
   `/app/remote/lfs/objects`) each request references, and
4. writes `export-decisions.json` (canonical JSON), `summary.txt` and one
   `rejected/<id>.deny` stanza per rejected request under `/app/out`.

The full contract is `environment/app/docs/export-gate-spec.md`. Grading is
byte-exact against an independent Python reimplementation
(`tests/supergate_kit.py`) that never imports the worker; it also mints
randomized scenarios so fixture-specific or hard-coded solutions fail.

## The four compounding shipped faults

The worker compiles and runs but decides wrongly. Faults span three modules; the
oracle (`solution/solve.sh`) rewrites those three and leaves the rest untouched.

1. **`policy.ts` — trusts the mutable branch.** Shipped code pins
   `refs.branches.main` (a permissive "dev" policy). Correct code selects a
   signed *release tag*.
2. **`policy.ts` — no signature verification.** Even after switching to tags, a
   correct solution must verify each tag's Ed25519 signature over its commit id
   against the trusted key. A forged higher tag (`v9.9.9`) and pre-release/
   unsigned tags must be ignored; the highest trusted stable tag (`v4.7.0`) wins.
3. **`lfs.ts` — size-only integrity.** Shipped code checks only the object's byte
   length. Correct code also hashes the object bytes and compares to the
   pointer's `sha256` oid, so a same-length swapped thumbnail is rejected.
4. **`corpus.ts` — sums instead of peaks.** Shipped SQL aggregates
   `sum(rows_scanned)`; the budget is measured against `max(rows_scanned)`, so a
   retried request is wrongly rejected under the shipped code.

Faults compound: the shipped worker follows the branch's permissive policy and
approves everything (leaking the disallowed-dashboard, blocked-user, over-budget
and tampered-thumbnail exports). Each fault, injected alone into an otherwise
correct worker, still fails at least one test.

## Validation performed (Windows, Node 24 + DuckDB 1.1.3 CLI + Python 3.14)

- Pure-Python Ed25519 in the kit passes an official RFC 8032 vector, and a
  Python-produced signature verifies under Node's native `crypto` using the exact
  SPKI-from-raw-hex construction the worker uses (and a tampered message fails).
- Correct build: 15/15 tests pass (2 container-only tests skip off `/app`).
- `solution/solve.sh` applied to the shipped tree reproduces the correct sources
  byte-for-byte, builds, and passes the suite.
- Shipped build and each isolated fault each fail their targeted test
  (f1 branch, f2 no-sig, f3 size-only, f4 sum). Across 25 randomized scenarios
  the correct build matches the oracle 25/25 while the shipped build diverges
  25/25.
- Default-config parity confirmed: the correct worker reproduces the oracle on
  the shipped `/app` fixtures byte-for-byte.

**Pending:** a real Docker build/run in the container (DuckDB CLI download,
`npm ci`, `tsc`, `pytest`) has not been executed here; everything was validated
with a locally installed Node, the pinned DuckDB CLI, and Python.
