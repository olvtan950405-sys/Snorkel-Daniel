# verifyd — release lockfile verification contract

`verifyd` is the pre-deployment gate for our model-serving stack. A release
bundle is a directory holding the deployment files plus a signed `deps.lock`
that pins the exact upstream model revision and its large-file artifacts. Before
a bundle is allowed to roll out, `verifyd` must confirm three things: the
lockfile was signed by a trusted maintainer, the bundle carries no unresolved
merge state, and every pinned artifact still matches what the upstream remote
actually serves.

This document is the contract. It fixes the input formats, the decision rules,
the precedence between them, and the exact bytes of the response. It does not
describe how the service is implemented.

## Service interface

The service is HTTP and listens on `VERIFYD_HOST` / `VERIFYD_PORT` (defaults
`127.0.0.1` and `8770`). The single route is:

```
POST /verify-lock
{"bundle": "<absolute path to a release bundle directory>"}
```

The response is always HTTP `200` with `Content-Type: application/json` and a
canonical JSON body (defined below). Any other method or path is `404` with an
empty JSON object body (`{}` plus one trailing newline). A request whose body
carries no `bundle` string is `400` with body `{"error":"missing bundle"}` plus
one trailing newline.

## Trust store and upstream sources

- **Maintainer keys** live under `MAINTAINERS_DIR` (default
  `/app/data/maintainers`), one PEM public key per file named `<key-id>.pub`.
  A lockfile's `signer` names the key id it was signed with; a signer with no
  corresponding `<key-id>.pub` is untrusted.
- **Model remote** is a bare git repository at `MODEL_REMOTE` (default
  `/app/data/model-remote.git`). It is the upstream of record — the local mirror
  of the Hugging Face repository — and its refs and tree are the source of truth
  for what a pin must match.
- **LFS object store** is a directory at `LFS_STORE` (default
  `/app/data/lfs-store`). Each large-file object is stored as a file whose name
  is its lower-case hex SHA-256 (`<oid>`), holding the object's raw bytes.

Signatures are Ed25519 over the lockfile payload (see below), as produced and
checked by `openssl pkeyutl`. Large files are tracked with the Git LFS pointer
format: a blob whose text is

```
version https://git-lfs.github.com/spec/v1
oid sha256:<64 lower-case hex>
size <decimal byte count>
```

## Lockfile format

`deps.lock` is UTF-8 text, one directive per line, in this order:

```
# verifyd lockfile v1
repo <repo-name>
ref <ref-name> <commit-sha>
lfs <path> sha256:<oid> <size>
lfs <path> sha256:<oid> <size>
...
signer <key-id>
signature <base64 Ed25519 signature>
```

- Comment lines begin with `#` and carry no semantics.
- `repo` names the upstream repository (informational, echoed back).
- `ref` pins one ref (for example `refs/heads/main`) to the 40-hex commit the
  bundle expects that ref to resolve to. Exactly one `ref` line is present.
- Each `lfs` line pins one large file inside that commit's tree to the SHA-256
  `<oid>` and byte `<size>` its LFS pointer must carry. Zero or more `lfs` lines
  may appear; `<path>` is repo-relative and never contains whitespace.
- `signer` names the maintainer key id.
- `signature` is the final line and carries the detached signature.

The **signed payload** is the byte sequence of every line preceding the
`signature` line, each terminated by a single `\n` (that is, the whole file with
the final `signature` line removed). The signature is verified against that
payload with the signer's public key.

A lockfile that cannot be parsed into the directives above (missing `ref`,
missing `signer`, missing `signature`, or a malformed `lfs`/`ref` line) is
malformed.

## Decision rules

Evaluate a bundle in the following order and stop at the first gate that fails;
the failing gate is the response `reason`.

1. **lockfile_missing** — `<bundle>/deps.lock` does not exist or is not a file.
2. **malformed_lockfile** — the lockfile does not parse per the format above.
3. **signature_invalid** — the signer key id is not in the trust store, or the
   Ed25519 signature does not verify against the signed payload.
4. **conflict_markers** — any regular file in the bundle (searched recursively)
   contains an unresolved merge conflict marker: a line that starts with
   `<<<<<<<`, `>>>>>>>`, or `|||||||`, or a line equal to `=======`.
5. **ref_mismatch** — the pinned ref is absent from the remote, or the remote
   resolves it to a commit other than the pinned one.
6. **artifact_mismatch** — for any pinned `lfs` entry, the pointer blob at
   `<commit>:<path>` in the remote does not carry the pinned oid and size, or the
   object store has no file for that oid, or the stored object's bytes do not
   hash to the oid with the pinned size.

If no gate fails the bundle is **verified**.

Bundle files must be read only as data. Values taken from the lockfile (paths,
ref names, commit ids) are untrusted input and must never be interpreted by a
shell when the service drives `git`, `openssl`, or the hashing tools.

## Response body

Canonical JSON: object keys sorted ascending by Unicode code point, compact
separators (`,` and `:` with no surrounding spaces), UTF-8, and exactly one
trailing `\n`. Numbers are integers. The object always has these keys:

- `ok` — boolean, `true` only for a verified bundle.
- `reason` — one of `verified`, `lockfile_missing`, `malformed_lockfile`,
  `signature_invalid`, `conflict_markers`, `ref_mismatch`, `artifact_mismatch`.
- `repo` — the parsed repo name, or `""` when it could not be parsed.
- `signer` — the parsed signer key id, or `""` when it could not be parsed.
- `ref` — `"ok"`, `"mismatch"`, `"missing"`, or `""` when the ref stage was not
  reached.
- `conflicts` — array of bundle-relative paths (sorted, code-point order) that
  carried a conflict marker; `[]` when the conflict stage passed or was not
  reached.
- `artifacts` — array (sorted by `name`) of objects `{"name":<path>,
  "status":<s>}` where `<s>` is `ok`, `pointer_mismatch`, `object_mismatch`, or
  `object_missing`; `[]` when the artifact stage was not reached.

Only the stages that were actually reached populate their fields. A
`signature_invalid` result carries `ref:""`, `conflicts:[]`, `artifacts:[]`; a
`conflict_markers` result carries `ref:""`, `artifacts:[]` and the populated
`conflicts`; a ref/artifact result carries the fully evaluated `ref`,
`conflicts:[]`, and the full `artifacts` array (every pinned entry, each with its
own status, even though the `reason` names only the first failing gate).

The same bundle, remote, and trust store must always yield byte-identical output.
