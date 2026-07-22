# mlgate — MLflow request scrubber contract

`mlgate` is the sanitizer our new Go gateway runs over a captured MLflow Tracking
REST stream before any of it is forwarded or written to a normalized request log.
Each captured request is classified by its MLflow endpoint, secret material is
redacted according to the endpoint's policy, and the whole stream is re-emitted as
one canonical JSON document.

This document is the contract. It fixes the input format, the classification and
redaction rules, and the exact bytes of the output. It does not describe how the
tool is implemented.

## Invocation

```
mlgate <capture-file>
```

The tool reads the capture at `<capture-file>`, writes the normalized document to
stdout as canonical JSON (defined below), and exits 0. With no argument it prints a
usage line to stderr and exits 2. A shipped sample capture lives at
`/app/fixtures/capture.jsonl`.

## Input format

The capture file is JSON Lines: one intercepted request per non-empty line. Blank
lines are ignored. Each line is a JSON object with these fields:

- `seq` — integer request sequence number. Echoed unchanged.
- `method` — HTTP method string (any case).
- `path` — the request URL path, with no query string or fragment.
- `query` — object mapping query-parameter name to string value. Optional; treated
  as `{}` when absent.
- `headers` — object mapping header name to string value. Optional; treated as `{}`
  when absent.
- `body` — the parsed JSON request body (an object), or `null`. Optional; treated
  as `null` when absent.

Every string in the capture is printable ASCII (code points `0x20`–`0x7E`).

## Endpoint classification

Each request is classified into exactly one `kind` from its `path`. Classification
works on a canonical form of the path:

1. If the path is longer than one character and ends with `/`, drop that one
   trailing `/`.
2. MLflow exposes each endpoint under both a GA and a `preview` route. Fold the
   preview route onto the GA route: if the (trimmed) path begins with
   `/api/2.0/preview/mlflow-artifacts`, replace that prefix with
   `/api/2.0/mlflow-artifacts`; otherwise if it begins with
   `/api/2.0/preview/mlflow`, replace that prefix with `/api/2.0/mlflow`.

The kind is then, in order:

- **artifact** — the canonical path begins with `/api/2.0/mlflow-artifacts/`. These
  are artifact proxy requests carrying presigned storage URLs.
- **tag** — the canonical path is exactly `/api/2.0/mlflow/runs/set-tag` or exactly
  `/api/2.0/mlflow/runs/log-batch`. These carry run tags.
- **generic** — the canonical path begins with `/api/2.0/mlflow/`. Any other
  recognized MLflow Tracking API call.
- **unknown** — anything else. Not a recognized MLflow endpoint.

## Redaction

Redaction replaces a secret value with a deterministic placeholder. For a value
`v`, the placeholder is

```
<REDACTED:HHHHHHHHHHHH>
```

where `HHHHHHHHHHHH` is the first 12 characters of the lower-case hex SHA-256 of the
UTF-8 bytes of `v`. The placeholder depends only on `v`: identical secret values
always redact to identical placeholders, and the output is byte-identical across
runs. A placeholder is never derived from a clock, a counter, or a random source.

Three classes of field are redacted:

1. **Secret headers — every kind, including unknown.** A header is secret when its
   name, compared case-insensitively, is `authorization`, `x-api-key`, or
   `x-mlflow-token`. Its entire value is redacted.

2. **Presigned query parameters — artifact kind only.** A query parameter is secret
   when its name, compared case-insensitively, is one of `x-amz-signature`,
   `x-amz-credential`, `x-amz-security-token`, `x-goog-signature`,
   `x-goog-credential`, `signature`, `sig`, or `awsaccesskeyid`. Its value is
   redacted. Other presigned parameters (`x-amz-algorithm`, `x-amz-date`,
   `x-amz-expires`, `x-amz-signedheaders`, and the like) are not secret and pass
   through unchanged.

3. **Sensitive tag values — tag kind only.** A run tag is sensitive when its key,
   lower-cased, contains any of the substrings `token`, `secret`, `password`,
   `passwd`, `credential`, `apikey`, `api_key`, `access_key`, or `private_key`. The
   tag's value is redacted; its key is preserved. Tags are found in the body two
   ways: a `set-tag` body carries a single `{"key":...,"value":...}` pair at the top
   level, and a `log-batch` body carries a `tags` array of `{"key":...,"value":...}`
   objects. Any `metrics` or `params` arrays in a `log-batch` body are not tags and
   pass through unchanged.

Redaction is gated on kind: presigned parameters are only redacted on an `artifact`
request, and tag values are only redacted on a `tag` request. A request that is
misclassified therefore leaks — recognizing the endpoint correctly is what makes
the policy apply.

## Output

The tool prints one canonical JSON object:

- `entries` — array of normalized requests, in input order. Each element is an
  object with keys:
  - `seq` — the echoed integer.
  - `method` — the method, upper-cased.
  - `path` — the original path, unchanged.
  - `kind` — `artifact`, `tag`, `generic`, or `unknown`.
  - `headers` — object of the request headers with every name lower-cased and
    secret values redacted.
  - `query` — object of the request query parameters (names unchanged) with secret
    values redacted per the kind.
  - `body` — the request body with sensitive tag values redacted per the kind, or
    `null`.
- `kinds` — object with all four keys `artifact`, `generic`, `tag`, `unknown`,
  each mapped to the integer count of entries of that kind.
- `redactions` — the total integer number of individual values replaced by a
  placeholder across all entries (each redacted header value, presigned parameter,
  and tag value counts one).

Canonical JSON means: object keys sorted ascending by Unicode code point, compact
separators (`,` and `:` with no surrounding spaces), UTF-8 with no `\uXXXX` escaping
of characters that do not require it (`<`, `>`, and `&` are emitted literally), and
exactly one trailing `\n`. The same capture always produces byte-identical output.
