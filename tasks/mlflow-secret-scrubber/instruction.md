The `mlgate` tool under `/app` is the sanitizer our new Go gateway runs over a
captured MLflow Tracking REST stream before any of it is forwarded or written to a
normalized request log. It reads a capture, works out which MLflow endpoint each
request hit, strips the secret material that endpoint is allowed to carry — bearer
tokens and API keys in headers, the signature and credential parameters on presigned
artifact URLs, and the values of sensitive run tags — and prints the whole stream
back as one canonical JSON document. The migration shim we inherited is wrong: it
misclassifies several endpoints, so credentials that should be redacted are sailing
through into the log in plaintext.

Fix the classifier and the redaction policy so the tool recognizes every endpoint
and scrubs every secret the contract says it must, deterministically, without ever
emitting one in plaintext. The exact endpoint taxonomy, the fields that count as
secret, how a redacted value is formed, and the precise JSON the tool must print are
all in `/app/docs/scrubber-contract.md` — follow it exactly. Build with `make` so the
binary lands at `/app/bin/mlgate`; a sample capture you can try it against ships at
`/app/fixtures/capture.jsonl`. The same capture must always produce byte-identical
output, and no value the contract marks secret may appear anywhere in what the tool
prints.
