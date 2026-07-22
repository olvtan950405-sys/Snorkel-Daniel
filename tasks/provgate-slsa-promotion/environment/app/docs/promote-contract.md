# provgate — release promotion verification contract

`provgate` is the gate a release pipeline runs before promoting a build from
staging to production. It confirms the build's provenance attestation was signed
by a trusted release key, that the attestation names a builder the org actually
trusts, that no bundle file still carries unresolved merge markers, that every
artifact the attestation pins matches its digest and size on disk, and that the
build is a legal forward step for production (no rollback, and production is
already at or above the release's minimum floor).

This document is the contract. It fixes the input formats, the decision rules and
their order, and the exact bytes of the output. It does not describe how the tool
is implemented.

## Invocation

```
provgate <bundle-dir>
```

The verdict is written to stdout as a canonical JSON object (defined below) and
the process exits 0. Configuration comes from the environment:

- `KEYSTORE_DIR` (default `/app/data/keystore`) — trust store of PEM public keys,
  one per file named `<key-id>.pub`.
- `ALLOWED_BUILDERS` (default `/app/data/allowed-builders`) — the builder
  allowlist (see below).
- `PROMOTED_STATE` (default `/app/data/promoted-state`) — production's current
  state.

## Trust and signing

Signatures are Ed25519 over the provenance payload, as produced and checked by
`openssl pkeyutl`. The signed **payload** is every provenance line preceding the
final `signature` line, each terminated by a single `\n`. A `signer` whose
`<key-id>.pub` is not in the trust store is untrusted.

## Builder allowlist

`ALLOWED_BUILDERS` is UTF-8 text, one entry per line. A line is an allowed builder
id after stripping leading and trailing whitespace; blank lines and lines whose
first non-whitespace character is `#` are ignored. A provenance whose `builder` id
is not present in this set is untrusted, **even when its signature is valid** — the
signing key attests who produced the attestation, the allowlist attests which
build system is permitted to ship to production.

## Production state

`PROMOTED_STATE` is UTF-8 text with one directive, `promoted <version>`, giving the
version currently live in production. A missing or unparseable state file is
treated as `promoted 0.0.0`.

## Provenance format

`<bundle-dir>/provenance` is UTF-8 text, one directive per line, in this order:

```
# provgate provenance v1
builder <builder-id>
source_version <version>
min_promoted <version>
artifact <name> <path> sha256:<oid> <size>
artifact <name> <path> sha256:<oid> <size>
...
signer <key-id>
signature <base64 Ed25519 signature>
```

- A `<version>` is three dot-separated decimal integers, `MAJOR.MINOR.PATCH`.
- `builder` is the id of the build system that produced this release.
- `source_version` is the version this build would promote to production;
  `min_promoted` is the lowest production version from which it may be promoted
  directly.
- Each `artifact` pins one file (bundle-relative, no whitespace) to its lower-case
  hex SHA-256 `<oid>` and byte `<size>`. One or more appear.
- `signer` names the release key id; `signature` is the final line.

A provenance that does not parse into the directives above (missing `builder`,
`source_version`, `min_promoted`, `signer`, or `signature`, a malformed version, or
a malformed `artifact` line) is malformed.

## Version ordering

Versions compare **numerically** field by field: `MAJOR`, then `MINOR`, then
`PATCH`, as integers. `2.0.0` is newer than `1.9.9`, and `10.0.0` is newer than
`9.0.0`. Textual/lexical comparison is not permitted.

## Decision rules

Evaluate a bundle in this order and stop at the first gate that fails; the failing
gate is the response `reason`.

1. **provenance_missing** — `<bundle-dir>/provenance` does not exist.
2. **malformed_provenance** — the provenance does not parse.
3. **signature_invalid** — the signer is untrusted or the signature does not
   verify against the payload.
4. **untrusted_builder** — the `builder` id is absent from the allowlist.
5. **conflict_markers** — any regular file in the bundle (searched recursively)
   contains an unresolved merge marker: a line starting with `<<<<<<<`,
   `>>>>>>>`, or `|||||||`, or a line equal to `=======`.
6. **artifact_mismatch** — for any artifact, its file is absent, its byte size
   differs from the pinned size, or its bytes do not hash to the pinned oid.
7. **version_rejected** — the build is not a legal forward step: `source_version`
   is not strictly newer than production's `promoted` version, or the `promoted`
   version is below the release's `min_promoted` floor.

If no gate fails the bundle is **verified**.

Values taken from the provenance (artifact paths in particular) are untrusted input
and must never be interpreted by a shell when the tool drives the hashing tools.

## Response body

Canonical JSON: object keys sorted ascending by Unicode code point, compact
separators (`,` and `:` with no spaces), UTF-8, and exactly one trailing `\n`. The
object always has these keys:

- `artifacts` — array (sorted by `name`) of objects `{"name":<name>,
  "status":<s>}` where `<s>` is `ok`, `sha_mismatch`, `size_mismatch`, or
  `missing`. Empty `[]` when the artifact stage was not reached.
- `builder` — the parsed builder id, or `""` when it could not be parsed.
- `ok` — boolean, `true` only for a verified bundle.
- `promoted` — production's current version (always populated; `0.0.0` when the
  state file is absent).
- `reason` — one of `verified`, `provenance_missing`, `malformed_provenance`,
  `signature_invalid`, `untrusted_builder`, `conflict_markers`,
  `artifact_mismatch`, `version_rejected`.
- `signer` — the parsed signer key id, or `""` when it could not be parsed.
- `version` — the parsed `source_version`, or `""` when it could not be parsed.

The `builder`, `signer`, and `version` fields are populated once the provenance
parses (i.e. from the signature gate onward); a `provenance_missing` or
`malformed_provenance` result carries all three as `""`. The artifact stage is
reached once the provenance parses and the signature, builder, and conflict gates
pass; from that point `artifacts` is the fully evaluated list (every artifact with
its own status), even on a later `version_rejected`. Any result before the artifact
stage carries `artifacts:[]`.

The same bundle, trust store, allowlist, and production state must always yield
byte-identical output.
