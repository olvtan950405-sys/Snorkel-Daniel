The `vaultgate` tool under `/app` is the sanitizer our new Go gateway runs over a
captured HashiCorp Vault audit-device stream before any of it is forwarded or
written to a normalized audit log. It reads a capture, works out which Vault mount
each event hit, strips the secret material that mount is allowed to carry — the
tokens in request headers, the issued token and accessor in an event's auth object,
and the secret fields in its data payload — and prints the whole stream back as one
canonical JSON document. The migration shim we inherited is wrong: it misreads
several mounts, so credentials that should be redacted are sailing through into the
log in plaintext.

Fix the classifier and the redaction policy so the tool recognizes every mount and
scrubs every secret the contract says it must, deterministically, without ever
emitting one in plaintext. The exact mount taxonomy, the fields that count as
secret, how a redacted value is formed, and the precise JSON the tool must print are
all in `/app/docs/audit-contract.md` — follow it exactly. Build with `make` so the
binary lands at `/app/bin/vaultgate`; a sample capture you can try it against ships
at `/app/fixtures/audit.jsonl`. The same capture must always produce byte-identical
output, and no value the contract marks secret may appear anywhere in what the tool
prints.
