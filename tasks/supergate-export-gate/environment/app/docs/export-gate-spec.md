# supergate export-gate contract

`supergate` is a background worker that decides which Apache Superset dashboard
export requests may proceed. It reads an audit-log corpus, resolves the trusted
export policy from a mirror of the release repository, verifies the Git LFS
thumbnails an export references, and writes a deterministic decision report.

This document is the source of truth for every behaviour and byte layout. When
the shipped worker and this document disagree, this document is correct.

## Inputs and configuration

All inputs are local; the worker never touches the network. Every path is
overridable through the environment (defaults in parentheses):

| Variable | Meaning |
|----------|---------|
| `AUDIT_LOG_PATH`   | export audit-log CSV (`/app/data/audit-log.csv`) |
| `POLICY_PACK_DIR`  | mirror of the policy-pack repo (`/app/remote/policy-pack`) |
| `LFS_OBJECTS_DIR`  | Git LFS object store (`/app/remote/lfs/objects`) |
| `THUMBNAILS_DIR`   | directory of LFS pointer files (`/app/data/thumbnails`) |
| `TRUSTED_KEY_PATH` | trusted release public key (`/app/data/trusted-release.pub`) |
| `OUTPUT_DIR`       | artifact output directory (`/app/out`) |
| `DUCKDB_BIN`       | DuckDB shell binary (`duckdb`) |

## Audit-log corpus (DuckDB)

The audit log is a CSV with a header row and these columns, in order:

```
request_id,dashboard,requested_by,rows_scanned,thumbnail
```

There is one row per `(request, thumbnail)` export event. A request that touched
several thumbnails, or that was scanned several times, appears on several rows.
`rows_scanned` is a non-negative integer. `thumbnail` is the file name of an LFS
pointer under `THUMBNAILS_DIR`, or empty when that event referenced no thumbnail.
Within one `request_id`, `dashboard` and `requested_by` are constant.

The worker reduces the corpus with DuckDB to exactly one summary per request:

- `dashboard`, `requested_by`: the request's (constant) values.
- `scanned_rows`: the **peak** rows scanned across the request's events —
  `max(rows_scanned)`. It is the peak scan that the row budget is measured
  against, never the sum across retries.
- `thumbnails`: the set of **distinct, non-empty** thumbnail file names the
  request references, sorted ascending by Unicode code point.

Summaries are processed and reported in ascending `request_id` order.

## Policy-pack resolution

`POLICY_PACK_DIR/refs.json` mirrors the release repository's refs:

```json
{
  "branches": { "main": "<commit>" },
  "tags": {
    "v2.4.0": { "commit": "<commit>", "signature": "<hex>" },
    "...":     { "commit": "<commit>", "signature": "<hex>" }
  }
}
```

Each commit's policy is at `POLICY_PACK_DIR/commits/<commit>/policy.json`.

The branch heads are mutable and **must not** be trusted. The worker selects the
policy from a **signed release tag**, chosen as follows:

1. A tag is a *release* only when its name is exactly `v<major>.<minor>.<patch>`
   (decimal integers, no pre-release or build suffix). Tags such as
   `v2.5.0-rc.1` are pre-releases and are never eligible.
2. A release tag is *trusted* only when its Ed25519 `signature` verifies, under
   the trusted release key, over the ASCII bytes of its `commit` string.
   A tag whose signature is missing, malformed, or made by any other key is
   discarded.
3. Among the trusted release tags, the one with the highest version precedence
   (compare `major`, then `minor`, then `patch` numerically) is selected.

The selected tag's `commit` is pinned and its `policy.json` is loaded. If no
trusted release tag exists the worker exits non-zero.

### Trusted key and signatures

`TRUSTED_KEY_PATH` holds the trusted release public key as 64 lowercase hex
characters (a raw 32-byte Ed25519 key), optionally followed by a newline. A
signature is 64 bytes rendered as 128 lowercase hex characters. Verification is
standard Ed25519 (RFC 8032) over the ASCII bytes of the commit id.

### Policy document

```json
{
  "policy_version": "2.4.0",
  "allowed_dashboards": ["finance-close", "ops-latency", "sales-overview"],
  "max_scanned_rows": 500000,
  "blocked_users": ["svc-legacy"],
  "require_thumbnail_integrity": true
}
```

## Git LFS thumbnail verification

A thumbnail pointer file (under `THUMBNAILS_DIR`) is the Git LFS v1 text format:

```
version https://git-lfs.github.com/spec/v1
oid sha256:<64 lowercase hex>
size <bytes>
```

The referenced object is stored at
`LFS_OBJECTS_DIR/<oid[0:2]>/<oid[2:4]>/<oid>`. A thumbnail **verifies** only when
all of the following hold:

- the pointer parses and declares an `oid` and an integer `size`,
- the object file exists,
- the object's byte length equals `size`, and
- the SHA-256 digest of the object bytes equals the declared `oid`.

A missing pointer, a missing object, a size mismatch, or a digest mismatch all
count as **unverified**. Checking the size alone, or trusting the pointer's own
declared oid without hashing the object, is not sufficient.

## Decision rules

Each request summary is evaluated against the selected policy. A request is
**approved** only when it clears every rule. When more than one rule fails, the
reported `reason` is the **first** failing rule in this fixed priority order:

1. `dashboard_not_allowed` — `dashboard` is not in `allowed_dashboards`.
2. `user_blocked` — `requested_by` is in `blocked_users`.
3. `row_budget_exceeded` — `scanned_rows` is strictly greater than
   `max_scanned_rows` (equal to the budget is allowed).
4. `thumbnail_unverified` — the policy has `require_thumbnail_integrity` set and
   at least one referenced thumbnail does not verify.

An approved request has `decision` `"approve"` and `reason` `"approved"`; any
failing request has `decision` `"reject"` and the reason above.

## Output artifacts

All artifacts are written under `OUTPUT_DIR`. Decisions are ordered by ascending
`request_id` everywhere they appear.

### `export-decisions.json`

Canonical JSON: keys sorted ascending by Unicode code point at every level,
compact (no spaces), UTF-8, exactly one trailing newline. Shape:

```json
{
  "generated_by": "supergate",
  "policy": { "source": "<tag>", "commit": "<commit>", "version": "<policy_version>" },
  "summary": { "total": <int>, "approved": <int>, "rejected": <int> },
  "decisions": [
    {
      "request_id": "<id>",
      "dashboard": "<dashboard>",
      "requested_by": "<user>",
      "scanned_rows": <int>,
      "thumbnails": ["<name>", ...],
      "decision": "approve" | "reject",
      "reason": "<reason>"
    }
  ]
}
```

### `summary.txt`

UTF-8 text, one trailing newline. Four header lines, a blank line, then one line
per request in `request_id` order:

```
supergate export gate
Policy: <tag> (<commit>) v<policy_version>
Requests: <total>  Approved: <approved>  Rejected: <rejected>

<request_id>  <APPROVE|REJECT>  <dashboard>  <reason>
```

The two spaces between fields on the summary and header lines are literal.

### `rejected/<request_id>.deny`

One stanza per **rejected** request (approved requests produce no file):

```
Request: <request_id>
Dashboard: <dashboard>
User: <requested_by>
Reason: <reason>
Action: manual-review
```
