# jwtaudit — Locksmith issuance audit contract

`jwtaudit` audits a snapshot of the Locksmith service's token issuance. It reads the
published key set (JWKS), the tokens the service handed out, and the sealed lease
records that back them, then decides — token by token — whether each token is
genuinely usable, and whether every sealed lease still corresponds to a live token.
The result is a single canonical JSON audit report on stdout.

This document is the contract. It fixes the input formats, the decision rules and
their order, and the exact bytes of the output. It does not describe how the tool is
implemented.

## Invocation

```
jwtaudit
```

The report is written to stdout as a canonical JSON object (defined at the end) and
the process exits 0. Configuration comes from the environment; each variable has the
default shown:

- `JWKS_PATH` (default `/app/data/jwks.json`) — the published key set.
- `TOKENS_DIR` (default `/app/data/tokens`) — directory of issued tokens.
- `LEASES_PATH` (default `/app/data/leases`) — the sealed lease store.
- `LEASE_KEY` (default `/app/data/keystore/lease.key`) — the lease sealing key.
- `AUDIT_ISSUER` (default `https://locksmith.acme.example`) — the issuer every
  token must claim.
- `AUDIT_NOW` (default `0`) — audit wall-clock, in Unix seconds (a decimal
  integer). Expiry and not-before are evaluated against this instant.

## The key set (JWKS)

`JWKS_PATH` is a JSON object `{"keys":[ ... ]}`. Each element describes one key:

- An RSA verification key:
  `{"kid":<id>,"kty":"RSA","alg":"RS256","status":<status>,"n":<b64url>,"e":<b64url>}`
  where `n` and `e` are the unpadded base64url big-endian modulus and public
  exponent.
- A shared HMAC key:
  `{"kid":<id>,"kty":"oct","alg":"HS256","status":<status>,"k":<b64url>}`
  where `k` is the unpadded base64url secret.

`<status>` is `active` or `retired`; any other value (or an absent field) is treated
as `active`. `<id>` (`kid`) names the key. If two entries share a `kid`, the **first**
in array order is used. An entry whose `kty`/`alg` pair is neither `RSA`/`RS256` nor
`oct`/`HS256`, or whose key material fails to base64url-decode, is ignored — its
`kid` is then simply unknown.

The algorithm a key uses is the `alg` **registered for that key in the JWKS**. A
token's own header `alg` is advisory: it is never trusted to select the verification
primitive, and it is never used as a fallback secret. The key binds the algorithm.

## Tokens

`TOKENS_DIR` is a directory. Every regular file whose name ends in `.jwt` is one
issued token; its `id` in the report is the file's base name (e.g. `req-01.jwt`).
Files with any other name are ignored. A token file holds one compact JWS,
`<header>.<payload>.<signature>`, possibly surrounded by ASCII whitespace which is
trimmed before parsing.

A token is **well-formed** only if all of the following hold:

- it splits on `.` into exactly three non-empty segments, each of which is valid
  unpadded base64url;
- the header segment base64url-decodes to a JSON object carrying a string `alg` and
  a string `kid`;
- the payload segment base64url-decodes to a JSON object carrying string `iss`,
  string `sub`, string `jti`, and integer `exp`, and — if the key `nbf` is present —
  an integer `nbf`.

An `exp` or `nbf` that is a JSON string, boolean, or non-integer number is not an
integer. A token that is not well-formed is `malformed`.

The **signing input** is the ASCII of the header and payload segments exactly as they
appear in the token, joined by a single `.` — the bytes the issuer actually signed.
It must never be rebuilt by re-encoding the decoded header/payload.

Signature verification uses the key's registered algorithm over the signing input:

- `RS256` — RSASSA-PKCS1-v1_5 with SHA-256 against the key's `(n, e)`.
- `HS256` — HMAC-SHA-256 with the key's secret `k`, compared in constant time.

## The lease store

`LEASES_PATH` is UTF-8 text, one record per line. Blank lines and lines whose first
non-whitespace character is `#` are ignored. A lease record is exactly five
whitespace-separated fields:

```
lease <jti> <subject> <not_after> <mac>
```

- the literal `lease`;
- `<jti>` — the token id this lease backs;
- `<subject>` — the subject the lease was issued to;
- `<not_after>` — a non-negative decimal integer (Unix seconds), the lease expiry;
- `<mac>` — unpadded base64url of the lease seal.

A line that does not have exactly these five fields, or whose `not_after` is not a
non-negative integer, is not a lease record and is ignored.

The lease seal covers the exact ASCII message

```
lease <jti> <subject> <not_after>
```

(the first four fields joined by single spaces, no trailing newline) under
HMAC-SHA-256 keyed by the **raw bytes** of the `LEASE_KEY` file. A record is
**authentic** when its `<mac>` base64url-decodes and equals that HMAC (compared in
constant time). If the key file is missing, no record is authentic.

## Decision rules (per token)

Evaluate each token in this order and stop at the first rule that applies; that rule
names the token's `status`:

1. `malformed` — the token is not well-formed (above).
2. `unknown_kid` — the header `kid` names no key in the JWKS.
3. `key_retired` — the named key's status is `retired`. A retired key is rejected
   even when the signature is otherwise valid: the key has been rotated out.
4. `bad_signature` — the signature does not verify under the key's registered
   algorithm over the signing input.
5. `wrong_issuer` — the payload `iss` is not equal to `AUDIT_ISSUER`.
6. `expired` — `exp` is less than or equal to `AUDIT_NOW`, or a present `nbf` is
   greater than `AUDIT_NOW`.
7. Otherwise the token is **sound**, and its status comes from its lease:
   - `no_lease` — no lease record has a matching `jti`.
   - `lease_forged` — a lease record has a matching `jti`, but none of the matching
     records is authentic.
   - `lease_mismatch` — the first authentic matching record (in file order) is
     authentic but its `subject` is not the token's `sub`, or its `not_after` is not
     the token's `exp`.
   - `active` — the first authentic matching record has `subject` equal to the
     token's `sub` and `not_after` equal to the token's `exp`.

The token header's declared `alg` is never used to pick the verification primitive
(rule 4) and is never used as an HMAC secret; a token that names a different
algorithm than its key simply fails rule 4.

## Orphan leases

A lease record is an **orphan** when it is authentic but its `jti` is not the `jti`
of any token whose final status is `active`. The report lists the sorted, de-duplicated
`jti`s of the orphan records.

## Response body

Canonical JSON: object keys sorted ascending by Unicode code point, compact
separators (`,` and `:` with no spaces), UTF-8, and exactly one trailing `\n`. Integer
values are bare decimal integers. The object always has these keys:

- `issuer` — the configured `AUDIT_ISSUER`.
- `now` — the configured `AUDIT_NOW`, as an integer.
- `ok` — boolean, `true` only when every token's status is `active` **and** there are
  no orphan leases.
- `orphan_leases` — the sorted, de-duplicated array of orphan `jti` strings (`[]`
  when there are none).
- `summary` — an object mapping each status that occurs at least once to its integer
  count, keys sorted ascending (`{}` when there are no tokens).
- `tokens` — an array, sorted ascending by `id`, of objects
  `{"id":<id>,"jti":<jti>,"kid":<kid>,"status":<status>,"subject":<subject>}`. For a
  `malformed` token, `jti`, `kid`, and `subject` are `""`; for every other status they
  are the parsed values.

The same key set, tokens, lease store, lease key, issuer, and now must always yield
byte-identical output.
