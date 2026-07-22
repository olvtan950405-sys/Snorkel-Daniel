# deploygate — signed deploy-webhook authorization contract

`deploygate` decides whether a single authenticated deploy webhook may proceed. It
reads one webhook request, the signer key ring, the deploy policy, and the seen-nonce
ledger — all stored in a SQLite database — and prints one canonical JSON decision on
stdout. It is what the release team runs to reproduce, offline, the decision the live
`/v1/deploy/authorize` endpoint makes for a request.

This document is the contract. It fixes the request format, the canonical string a
signature covers, the composer.lock dependency fingerprint, the decision rules and the
exact order they run in, and the exact bytes of the output. It does not describe how the
tool is implemented.

## Invocation

```
deploygate <request.json>
```

The single argument is the path to the request file (below). The decision is written to
stdout as a canonical JSON object (defined at the end) and the process exits 0.
Configuration comes from the environment, with the defaults shown:

- `DEPLOYGATE_DB` (default `/app/data/deploygate.db`) — the SQLite database holding the
  key ring, the deploy policy, and the nonce ledger.
- `DEPLOYGATE_NOW` (default: the current system clock, whole seconds since the Unix
  epoch) — the instant against which the request timestamp's freshness is judged. When
  set it must be a base-ten integer number of seconds.
- `DEPLOYGATE_WINDOW_SEC` (default `300`) — the half-width, in seconds, of the accepted
  timestamp window (see `stale_timestamp`). When set it must be a non-negative integer.

## The request

The request file is a JSON object. It is **well-formed** only if every one of the
following holds; if any fails, the request is `malformed`:

- `method` — a non-empty string.
- `path` — a non-empty string.
- `key_id` — a non-empty string.
- `timestamp` — a JSON integer (a boolean, a string, or a number with a fractional part
  is not an integer).
- `nonce` — a non-empty string.
- `signature` — a non-empty string.
- `composer_lock` — a JSON object. Within it, each of the optional keys `packages` and
  `packages-dev`, when present, must be a JSON array, and every element of that array
  must be a JSON object carrying a non-empty string `name` and a non-empty string
  `version`. Keys of `composer_lock` other than `packages` and `packages-dev` are
  ignored. When `packages` or `packages-dev` is absent it is treated as empty.

## The composer.lock dependency fingerprint

The **dependency fingerprint** of a request is derived only from the locked package
identities, so that reformatting the lock, reordering its packages, or changing volatile
metadata (hashes, timestamps, URLs) does not change it, while adding, removing, or
re-versioning a dependency does.

Collect, from both `composer_lock.packages` and `composer_lock.packages-dev`, the string
`name` `"@"` `version` for every entry (an entry that appears in both arrays, or twice in
one array, contributes twice). Sort these strings ascending by byte value. The
fingerprint content is the concatenation of each sorted string followed by a single `\n`
(the empty string when there are no entries). The **fingerprint** is the lowercase hex
SHA-256 of that content.

## The signer key ring, policy, and nonce ledger (SQLite)

`DEPLOYGATE_DB` is a SQLite database with three tables:

- `keys(key_id TEXT, secret_b64 TEXT, status TEXT)` — one row per issued signing key.
  `secret_b64` is the standard-base64 (RFC 4648, with padding) encoding of the raw HMAC
  secret bytes. `status` is `active` for a key currently valid for signing; any other
  value (for example `retired` or `revoked`, as after a key rollover) means the key is no
  longer valid. Look a key up by its `key_id`; if two rows share a `key_id`, the one with
  the smallest `rowid` is used.
- `policy(fingerprint TEXT, active INTEGER)` — the allowed dependency fingerprints. The
  **active policy fingerprint** is the `fingerprint` of the active row; a row is active
  when `active` is `1`. If several rows are active, the one with the largest `rowid` is
  used.
- `nonces(key_id TEXT, nonce TEXT)` — the ledger of `(key_id, nonce)` pairs that have
  already authorized a deploy. A pair is present at most once.

## The canonical request string and the signature

The signature covers the exact request. The **canonical request string** is the
following seven ASCII lines, each terminated by a single `\n`, in this order:

```
deploygate-authorize-v1
<method>
<path>
<key_id>
<timestamp>
<nonce>
<fingerprint>
```

That is: the literal tag `deploygate-authorize-v1`; the request `method`; the request
`path`; the request `key_id`; the request `timestamp` as its base-ten decimal; the
request `nonce`; and the dependency fingerprint (the lowercase hex above). The expected
signature is the lowercase hex HMAC-SHA256 of this string under the key's raw secret
bytes. Because the fingerprint and every routing field are bound into the signed string,
a request whose lock, path, method, timestamp, or nonce has been altered after signing no
longer verifies — a signature can never be lifted onto a different request.

The provided `signature` is accepted only if it equals the expected signature under a
constant-time comparison.

## Decision rules

Evaluate the rules in this order and stop at the first that applies; that rule names the
decision's `status`:

1. `malformed` — the request is not well-formed (above).
2. `unknown_key` — no `keys` row has the request's `key_id`.
3. `revoked_key` — the key exists but its `status` is not `active`.
4. `stale_timestamp` — the request timestamp lies outside the window, i.e.
   `abs(now - timestamp) > DEPLOYGATE_WINDOW_SEC`, where `now` is `DEPLOYGATE_NOW`. Both
   a timestamp too far in the past and one too far in the future are stale.
5. `bad_signature` — the provided `signature` does not equal the expected signature.
6. `policy_mismatch` — the request's dependency fingerprint is not the active policy
   fingerprint.
7. `replayed` — the pair `(key_id, nonce)` is already present in the nonce ledger.
8. `authorized` — otherwise.

Reaching `authorized` (and only then) records the `(key_id, nonce)` pair in the ledger,
durably and atomically, so that an identical request replayed afterwards is `replayed`. A
request that stops at any earlier rule must **not** record its nonce: a rejected attempt
never consumes a nonce.

## Response body

Canonical JSON: object keys sorted ascending by Unicode code point, compact separators
(`,` and `:` with no spaces), non-ASCII escaped, forward slashes left unescaped, and
exactly one trailing `\n`. The object always has exactly these keys:

- `authorized` — boolean, `true` only when `status` is `authorized`.
- `fingerprint` — the request's dependency fingerprint (lowercase hex) when the request
  is well-formed; the empty string when it is `malformed`.
- `key_id` — the request's `key_id` when that field is a string (possibly empty); the
  empty string when it is absent or not a string.
- `status` — the decision status named above.

The same request, database, `now`, and window must always yield byte-identical output.
