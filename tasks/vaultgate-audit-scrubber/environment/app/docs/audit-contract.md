# vaultgate — Vault audit stream scrubber contract

`vaultgate` is the sanitizer our new Go gateway runs over a captured HashiCorp Vault
audit-device stream before any of it is forwarded or written to a normalized audit
log. Each captured event is classified by the Vault mount its request hit, secret
material is redacted according to the mount's policy, and the whole stream is
re-emitted as one canonical JSON document.

This document is the contract. It fixes the input format, the classification and
redaction rules, and the exact bytes of the output. It does not describe how the
tool is implemented.

## Invocation

```
vaultgate <audit-file>
```

The tool reads the capture at `<audit-file>`, writes the normalized document to
stdout as canonical JSON (defined below), and exits 0. With no argument it prints a
usage line to stderr and exits 2. A shipped sample capture lives at
`/app/fixtures/audit.jsonl`.

## Input format

The capture file is JSON Lines: one intercepted audit event per non-empty line.
Blank lines are ignored. Each line is a JSON object with these fields:

- `id` — integer event sequence number. Echoed unchanged.
- `type` — the event type string, `request` or `response` (any case).
- `path` — the Vault API path the request hit, with no leading slash and no query
  string (for example `secret/data/app/db` or `auth/approle/login`).
- `headers` — object mapping header name to an array of string values. Optional;
  treated as `{}` when absent.
- `auth` — the event's auth object, or `null`. Optional; treated as `null` when
  absent. When present it carries the issued token material and token metadata.
- `data` — the request or response data payload (an object), or `null`. Optional;
  treated as `null` when absent.

Every string in the capture is printable ASCII (code points `0x20`–`0x7E`).

## Endpoint classification

Each event is classified into exactly one `kind` from its `path`. Classification
works on a canonical form of the path:

1. If the path is longer than one character and ends with `/`, drop that one
   trailing `/`.
2. Two secrets engines are each mounted twice, and the secondary mount must be
   folded onto the primary before matching. If the (trimmed) path begins with
   `kv/`, replace that `kv/` prefix with `secret/`; otherwise if it begins with
   `crypto/`, replace that `crypto/` prefix with `transit/`.

The kind is then, in order:

- **kv** — the canonical path begins with `secret/data/` or `secret/metadata/`.
  These are KV v2 secret reads and writes; their data carries the stored secret.
- **auth** — the canonical path begins with `auth/`. These are login and token
  issuance requests; their data carries credentials and their auth object carries
  the issued token.
- **transit** — the canonical path begins with `transit/`. These are Transit
  cryptographic operations; their data carries plaintext, ciphertext, and key
  material.
- **sys** — the canonical path begins with `sys/`. System-backend calls.
- **unknown** — anything else. Not one of the mounts above.

## Redaction

Redaction replaces a secret value with a deterministic placeholder. For a value
`v`, the placeholder is

```
hmac-sha256:HHHH…HHHH
```

where `HHHH…HHHH` is the 64-character lower-case hex HMAC-SHA256 of the UTF-8 bytes
of `v`, keyed with the audit device's fixed salt: the UTF-8 bytes of the exact
string

```
vaultgate-audit-hmac-key-v1
```

The placeholder depends only on `v`: identical secret values always redact to
identical placeholders, and the output is byte-identical across runs. A placeholder
is never derived from a clock, a counter, or a random source.

Three classes of field are redacted:

1. **Secret headers — every kind, including unknown.** A header is secret when its
   name, compared case-insensitively, is `x-vault-token`, `authorization`, or
   `x-vault-wrapping-token`. Every string in its value array is redacted; a
   non-secret header's value array passes through unchanged. Header names are
   lower-cased in the output either way.

2. **Auth token fields — every kind.** When an event has an `auth` object, the
   values of its `client_token` and `accessor` fields are redacted whenever present
   as strings. Every other auth field (`policies`, `token_policies`, `metadata`,
   `lease_duration`, and the like) passes through unchanged. A missing or `null`
   auth object stays `null`.

3. **Secret data — gated by kind.** The `data` object is redacted according to the
   event's kind:
   - **kv** — KV v2 nests the stored secret one level down under a `data` key.
     Every string value inside that inner `data` object is redacted; its keys are
     preserved. Any other top-level field of `data` (`options`, `version`,
     `metadata`, and so on) passes through unchanged.
   - **transit** — the value of a top-level `data` field is redacted when its name,
     lower-cased, is exactly `plaintext`, `ciphertext`, `key`, or `context`. Other
     fields pass through unchanged.
   - **auth** — the value of a top-level `data` field is redacted when its name,
     lower-cased, contains any of the substrings `password`, `secret_id`, `token`,
     `passcode`, or `private_key`. Other fields (for example `role_id` or
     `username`) pass through unchanged.
   - **sys** and **unknown** — `data` passes through unchanged; no data field is
     redacted.

Data redaction is gated on kind: the nested KV rule applies only to a `kv` event,
the Transit field set only to a `transit` event, and the credential substrings only
to an `auth` event. An event that is misclassified therefore leaks its data —
recognizing the mount correctly is what makes the policy apply. Only redacted values
count toward `redactions`; each redacted header value, auth token field, and data
field counts one.

## Output

The tool prints one canonical JSON object:

- `events` — array of normalized events, in input order. Each element is an object
  with keys:
  - `id` — the echoed integer.
  - `type` — the type, lower-cased.
  - `path` — the original path, unchanged.
  - `kind` — `kv`, `auth`, `transit`, `sys`, or `unknown`.
  - `headers` — object of the request headers with every name lower-cased and each
    secret value array element redacted.
  - `auth` — the auth object with `client_token` and `accessor` redacted, or
    `null`.
  - `data` — the data object with secret fields redacted per the kind, or `null`.
- `kinds` — object with all five keys `auth`, `kv`, `sys`, `transit`, `unknown`,
  each mapped to the integer count of events of that kind.
- `redactions` — the total integer number of individual values replaced by a
  placeholder across all events.

Canonical JSON means: object keys sorted ascending by Unicode code point, compact
separators (`,` and `:` with no surrounding spaces), UTF-8 with no `\uXXXX` escaping
of characters that do not require it (`<`, `>`, and `&` are emitted literally), and
exactly one trailing `\n`. The same capture always produces byte-identical output.
