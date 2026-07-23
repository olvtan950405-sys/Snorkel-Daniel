# oci-trust — signed OCI release admission trust contract

`oci-trust` is the background verifier the release-admission service runs to decide,
offline, whether one candidate container release may be admitted. It reproduces the trust
decision the live Fastify `/v1/admission/oci` endpoint makes for a single release, from a
single **incident case** drawn from the mirrored corpus. It reads the case, the trusted
signer key ring, prints one canonical JSON decision on stdout, and — when a graph path is
given — writes a Graphviz DOT rendering of the trust evidence.

This document is the contract. It fixes the case format, the canonical string a tag
signature covers, the decision rules and the exact order they run in, the exact bytes of
the JSON decision, and the exact bytes of the DOT graph. It does not describe how the tool
is implemented.

## Invocation

```
oci-trust <case.json> [graph.dot]
```

The first argument is the path to one incident case (below). The decision is written to
stdout as a canonical JSON object (defined at the end) and the process exits 0. When a
second argument is given, the trust-evidence graph is written to that path as Graphviz DOT
(also defined at the end); when it is absent, no graph file is written and the decision is
still printed. Configuration comes from the environment, with the default shown:

- `OCI_TRUST_KEYRING` (default `/app/data/trusted-keys.json`) — the trusted signer key
  ring (below).

Nothing is fetched from the network: the incident corpus and the key ring are mirrored
into the image at build time and read from the local filesystem.

## The trusted signer key ring

`OCI_TRUST_KEYRING` is a JSON object `{ "keys": [ … ] }`. Each entry is an object:

- `key_id` — a non-empty string naming the signing key.
- `algorithm` — the string `ed25519`.
- `public_key` — the signer's Ed25519 public key as 64 lowercase hex characters (the raw
  32-byte key).
- `status` — `active` for a key currently valid for signing; any other value (for example
  `retired` or `revoked`, as after a key rollover) means the key is no longer valid.

Look a key up by its `key_id`; if two entries share a `key_id`, the one appearing first in
the array is used.

## The incident case

The case file is a JSON object. It is **well-formed** only if every one of the following
holds; if any fails, the case is `malformed`:

- `release` — an object carrying non-empty strings `repo`, `tag`, `target_commit`, and
  `image_digest`.
- `tag` — the signed tag object, an object carrying non-empty strings `repo`, `tag`,
  `target_commit`, `signer_key_id`, and `signature`.
- `refs` — an object whose every value is a string. It is the remote ref advertisement:
  it maps a tag name to the commit the mutable remote currently advertises for it.
- `attestation` — an object whose every value is a string. It maps a commit to the image
  digest that was attested for that commit at signing time.
- `hooks` — an object whose every value is an object carrying a boolean `installed` and a
  boolean `enabled`. It is the repository's installed server-side hooks.

## The canonical tag string and the signature

The signed tag object is the trust anchor: the remote ref is mutable and unsigned and must
never be trusted over it. The tag `signature` is an Ed25519 signature, made under the
signer's key, over the **canonical tag string**: the following five ASCII lines, each
terminated by a single `\n`, in this order:

```
oci-trust-tag-v1
<tag.repo>
<tag.tag>
<tag.target_commit>
<tag.signer_key_id>
```

That is: the literal tag `oci-trust-tag-v1`; the tag object's `repo`; its `tag`; its
`target_commit`; and its `signer_key_id`. Because the target commit is bound into the
signed string, a tag object whose `target_commit` was altered after signing — a tag moved
to point at a different commit — no longer verifies. The `signature` (128 lowercase hex
characters, the raw 64-byte Ed25519 signature) is accepted only if it is a valid Ed25519
signature of the canonical tag string under the signer's public key.

## Decision rules

Evaluate the rules in this order and stop at the first that applies; that rule names the
decision's `status`:

1. `malformed` — the case is not well-formed (above).
2. `unknown_signer` — no key-ring entry has `tag.signer_key_id` as its `key_id`.
3. `revoked_signer` — the signer key exists but its `status` is not `active`.
4. `bad_tag_signature` — `tag.signature` is not a valid Ed25519 signature of the canonical
   tag string under the signer's public key.
5. `ref_mismatch` — the signed tag does not match the release and the remote. It applies
   unless **all** of the following hold: `release.repo` equals `tag.repo`; `release.tag`
   equals `tag.tag`; `release.target_commit` equals `tag.target_commit`; the `refs` object
   has a value for the key `tag.tag`; and that value equals `tag.target_commit`. (A remote
   ref that advertises a commit other than the signed target, or a release that claims a
   different repo, tag, or commit than the signed tag, is a mismatch: the signed tag — not
   the mutable ref or the release claim — is authoritative.)
6. `digest_mismatch` — the `attestation` object has no value for the key
   `tag.target_commit`, or that value does not equal `release.image_digest`. (The image
   the release presents is not the image attested for the signed commit.)
7. `missing_hook` — the required server-side hooks are not all enforced. Each of the
   required hooks `pre-receive` and `update` must appear in `hooks` with both `installed`
   and `enabled` `true`; if any required hook is absent, not installed, or not enabled, the
   repository is untrusted.
8. `admitted` — otherwise.

## Response body (stdout)

Canonical JSON: object keys sorted ascending by Unicode code point, compact separators
(`,` and `:` with no spaces), non-ASCII escaped, forward slashes left unescaped, and
exactly one trailing `\n`. The object always has exactly these keys:

- `admitted` — boolean, `true` only when `status` is `admitted`.
- `repo` — `release.repo` when it is a string, else the empty string.
- `signer_key_id` — `tag.signer_key_id` when it is a string, else the empty string.
- `status` — the decision status named above.
- `tag` — `release.tag` when it is a string, else the empty string.
- `target_commit` — `tag.target_commit` when it is a string, else the empty string.

## Trust-evidence graph (DOT)

When a graph path is given, `oci-trust` writes a Graphviz DOT digraph named `trust`. The
graph has a fixed topology — always the same six nodes and five edges — so that a rendering
that omits any of the trust evidence is detectable. The bytes are exactly the following
fourteen lines, each terminated by a single `\n` (the final `}` line included), with
two-space indentation:

```
digraph trust {
  rankdir=LR;
  node [shape=box];
  "release" [label="<release_label>"];
  "signed_tag" [label="<tag_label>"];
  "signer" [label="<signer_label>"];
  "commit" [label="<commit_label>"];
  "image" [label="<image_label>"];
  "decision" [label="<status>", style=filled, fillcolor="<color>"];
  "release" -> "signed_tag" [label="claims"];
  "signed_tag" -> "signer" [label="signed_by"];
  "signed_tag" -> "commit" [label="targets"];
  "commit" -> "image" [label="attested"];
  "image" -> "decision" [label="verdict"];
}
```

The labels are computed from the case, and each is emitted inside double quotes with a
backslash before any embedded `"` or `\` character (no other escaping):

- `<release_label>` — `release.repo` (or the empty string if not a string), then `@`, then
  `release.tag` (or the empty string).
- `<tag_label>` — the literal `tag `, then `release.tag` (or the empty string).
- `<signer_label>` — `tag.signer_key_id` when it is a non-empty string, else `-`.
- `<commit_label>` — the first twelve characters of `tag.target_commit` when it is a
  non-empty string, else `-`.
- `<image_label>` — `release.image_digest` when it is a non-empty string, else `-`.
- `<status>` — the decision status.
- `<color>` — `green` when the decision is `admitted`, else `red`.

The same case, key ring, and graph path must always yield byte-identical stdout and a
byte-identical graph file.
