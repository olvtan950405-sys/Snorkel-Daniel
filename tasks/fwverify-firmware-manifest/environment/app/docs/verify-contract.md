# fwverify — firmware update verification contract

`fwverify` is the gate a fleet controller runs before applying a firmware update
bundle to a device. It confirms the bundle's manifest was signed by a trusted
release key, that no bundle file still carries unresolved merge markers, that
every component image matches the digest and size the manifest pins, and that the
update is a legal forward step for the device it targets (no rollback, and the
device is above the update's minimum base version).

This document is the contract. It fixes the input formats, the decision rules and
their order, and the exact bytes of the output. It does not describe how the tool
is implemented.

## Invocation

```
fwverify <bundle-dir>
```

The verdict is written to stdout as a canonical JSON object (defined below) and
the process exits 0. Configuration comes from the environment:

- `MAINTAINERS_DIR` (default `/app/data/maintainers`) — trust store of PEM public
  keys, one per file named `<key-id>.pub`.
- `DEVICE_STATE` (default `/app/data/device-state`) — the target device's state.

## Trust and signing

Signatures are Ed25519 over the manifest payload, as produced and checked by
`openssl pkeyutl`. The signed **payload** is every manifest line preceding the
final `signature` line, each terminated by a single `\n`. A `signer` whose
`<key-id>.pub` is not in the trust store is untrusted.

## Device state

`DEVICE_STATE` is UTF-8 text with one directive, `installed <version>`, giving the
firmware version currently on the device. A missing or unparseable state file is
treated as `installed 0.0.0`.

## Manifest format

`<bundle-dir>/manifest` is UTF-8 text, one directive per line, in this order:

```
# fwverify manifest v1
version <version>
min_from <version>
component <name> <file> sha256:<oid> <size>
component <name> <file> sha256:<oid> <size>
...
signer <key-id>
signature <base64 Ed25519 signature>
```

- A `<version>` is three dot-separated decimal integers, `MAJOR.MINOR.PATCH`.
- `version` is the firmware version this bundle installs; `min_from` is the lowest
  installed version from which this update may be applied directly.
- Each `component` pins one image file (repo-relative, no whitespace) to its
  lower-case hex SHA-256 `<oid>` and byte `<size>`. One or more appear.
- `signer` names the release key id; `signature` is the final line.

A manifest that does not parse into the directives above (missing `version`,
`min_from`, `signer`, or `signature`, a malformed version, or a malformed
`component` line) is malformed.

## Version ordering

Versions compare **numerically** field by field: `MAJOR`, then `MINOR`, then
`PATCH`, as integers. `2.0.0` is newer than `1.9.9`, and `10.0.0` is newer than
`9.0.0`. Textual/lexical comparison is not permitted.

## Decision rules

Evaluate a bundle in this order and stop at the first gate that fails; the failing
gate is the response `reason`.

1. **manifest_missing** — `<bundle-dir>/manifest` does not exist.
2. **malformed_manifest** — the manifest does not parse.
3. **signature_invalid** — the signer is untrusted or the signature does not
   verify against the payload.
4. **conflict_markers** — any regular file in the bundle (searched recursively)
   contains an unresolved merge marker: a line starting with `<<<<<<<`,
   `>>>>>>>`, or `|||||||`, or a line equal to `=======`.
5. **component_mismatch** — for any component, its file is absent, its byte size
   differs from the pinned size, or its bytes do not hash to the pinned oid.
6. **version_rejected** — the update is not a legal forward step: the bundle
   `version` is not strictly newer than the device's `installed` version, or the
   device's `installed` version is below the bundle's `min_from`.

If no gate fails the bundle is **verified**.

Values taken from the manifest (component file names in particular) are untrusted
input and must never be interpreted by a shell when the tool drives `openssl` or
the hashing tools.

## Response body

Canonical JSON: object keys sorted ascending by Unicode code point, compact
separators (`,` and `:` with no spaces), UTF-8, and exactly one trailing `\n`. The
object always has these keys:

- `components` — array (sorted by `name`) of objects `{"name":<name>,
  "status":<s>}` where `<s>` is `ok`, `sha_mismatch`, `size_mismatch`, or
  `missing`. Empty `[]` when the component stage was not reached.
- `installed` — the device's installed version (always populated; `0.0.0` when the
  state file is absent).
- `ok` — boolean, `true` only for a verified bundle.
- `reason` — one of `verified`, `manifest_missing`, `malformed_manifest`,
  `signature_invalid`, `conflict_markers`, `component_mismatch`, `version_rejected`.
- `signer` — the parsed signer key id, or `""` when it could not be parsed.
- `version` — the parsed bundle version, or `""` when it could not be parsed.

The component stage is reached once the manifest parses and the signature and
conflict gates pass; from that point `components` is the fully evaluated list
(every component with its own status), even on a later `version_rejected`. A
`signature_invalid`, `conflict_markers`, `malformed_manifest`, or
`manifest_missing` result carries `components:[]`.

The same bundle, trust store, and device state must always yield byte-identical
output.
