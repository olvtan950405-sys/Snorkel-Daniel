# attestgate — RelayCast signed topology attestation contract

`attestgate` reproduces the signed topology attestation for a snapshot of the
RelayCast relay network. It reads the network's GraphML topology, the per-edge probe
records (the FFprobe summary of each relayed MPEG-TS segment), the relay signer key
ring, and the per-edge Ed25519 signatures. It then decides — edge by edge — whether
each edge is genuinely attested, and folds the attested edges into a single Merkle
root. The result is one canonical JSON provenance report on stdout.

This document is the contract. It fixes the input formats, the per-edge decision rules
and their order, the exact canonicalization of a probe record, the edge attestation
message that a signature binds, the Merkle construction, and the exact bytes of the
output. It does not describe how the tool is implemented.

## Invocation

```
attestgate
```

The report is written to stdout as a canonical JSON object (defined at the end) and
the process exits 0. Configuration comes from the environment; each variable has the
default shown:

- `TOPOLOGY_PATH` (default `/app/data/topology.graphml`) — the GraphML topology.
- `PROBES_DIR` (default `/app/data/probes`) — directory of probe records; the record
  for a segment `S` is the file `PROBES_DIR/S.json`.
- `KEYRING_PATH` (default `/app/data/keyring.json`) — the relay signer public keys.
- `SIGS_DIR` (default `/app/data/sigs`) — per-edge signatures; the signature for an
  edge with id `E` is the file `SIGS_DIR/E.sig`.
- `ATTEST_NETWORK` (default `relaycast-mainnet`) — the network id bound into every
  edge attestation message and echoed in the report.

## The topology (GraphML)

`TOPOLOGY_PATH` is a GraphML document (`http://graphml.graphdrawing.org/xmlns`). Only
the following is consulted:

- `<key id=... for="edge" attr.name=.../>` declarations, which map a data key id to an
  attribute name. The two attribute names that matter are `segment` and `signer`.
- `<node id=.../>` elements inside `<graph>`, whose `id`s form the set of declared
  nodes.
- `<edge id=... source=... target=...>` elements inside `<graph>`. Each edge may carry
  `<data key=...>value</data>` children; a data child is resolved to an attribute name
  through the `<key>` declarations.

An `<edge>` **without** a non-empty `id` attribute is ignored entirely — it does not
appear in the report. Every edge that has an `id` is reported. Its `id` is the report
key; if two edges share an `id`, the **first** in document order is used and later ones
are ignored.

An edge with an `id` is **structurally sound** only if all of the following hold:

- it has a non-empty `source` and a non-empty `target`;
- both `source` and `target` name declared `<node>` ids;
- it carries exactly one `segment` data value and exactly one `signer` data value, and
  both are non-empty.

An edge that has an `id` but is not structurally sound is `broken_edge`. Its `source`,
`target`, `segment`, and `signer` in the report are whatever was parsed, or the empty
string when absent (when a data attribute appears more than once, the report shows the
first occurrence).

## Probe records (FFprobe summaries)

For a structurally sound edge, `PROBES_DIR/<segment>.json` is the FFprobe summary of
the MPEG-TS segment the edge relays. It must be a JSON object with:

- a string `segment` equal to the edge's segment id (and to the file's base name);
- a `format` object with:
  - a string `format_name` equal to `mpegts` (RelayCast carries only MPEG-TS);
  - a string `duration` matching `^[0-9]+\.[0-9]{6}$` (seconds with exactly six
    fractional digits, as FFprobe prints);
  - a `size` that is a non-negative integer, or a string of one or more decimal digits;
  - an integer `nb_streams` equal to the number of entries in `streams`;
- a `streams` array with at least one entry, where every entry is an object with:
  - an integer `index`; across the array the indices are exactly the set
    `0, 1, ..., nb_streams-1`, each appearing once (a permutation, in any order);
  - a string `codec_type` that is either `video` or `audio`;
  - a non-empty string `codec_name`;
  - a non-negative integer `packets`;
  - a non-negative integer `bytes`;
- **exactly one** stream whose `codec_type` is `video` (a relay segment carries a
  single video program; audio streams may be zero or more).

A JSON value that is a boolean, or a number with a fractional part, is not an integer.
If the probe file is missing, does not parse, or violates any rule above, the edge is
`bad_probe`.

### Canonical probe descriptor

A valid probe record is reduced to a **canonical descriptor**: the compact JSON object
(UTF-8, keys sorted ascending by Unicode code point, separators `,` and `:` with no
spaces, integers as bare decimals) with exactly these fields:

```
{"duration_ms":<int>,"format":"mpegts","segment":<segment>,"size":<int>,"streams":[<stream>, ...]}
```

- `duration_ms` — the integer `floor(total_microseconds / 1000)`, where
  `total_microseconds = seconds * 1000000 + fractional_microseconds` is read exactly
  from the six-digit `duration` string (no floating-point rounding).
- `size` — the integer value of the record's `size`.
- `streams` — the stream objects **sorted ascending by `index`**, each written as

  ```
  {"bytes":<int>,"codec":<codec_name>,"index":<int>,"packets":<int>,"type":<codec_type>}
  ```

The **probe digest** of an edge is the lowercase hex SHA-256 of the canonical
descriptor bytes.

## The signer key ring

`KEYRING_PATH` is a JSON object `{"keys":[ ... ]}`. Each entry is
`{"id":<signer id>,"alg":"ed25519","key":<b64url>}`, where `key` is the unpadded
base64url of the 32-byte Ed25519 public key. An entry whose `alg` is not `ed25519`,
whose `key` does not base64url-decode to exactly 32 bytes, or whose `id` is empty, is
ignored. If two entries share an `id`, the **first** in array order is used.

## Edge attestation message and signatures

The signature for an edge is the file `SIGS_DIR/<id>.sig`, holding the unpadded
base64url of a 64-byte Ed25519 signature (surrounding ASCII whitespace is trimmed).

The signature is verified with the public key of the edge's `signer` over the exact
**edge attestation message** — the following ASCII bytes, each field on its own line
and a trailing newline after the last:

```
relaycast-attest-v1
<network>
<edge id>
<source>
<target>
<segment>
<probe digest hex>
```

That is, the seven lines `relaycast-attest-v1`, `ATTEST_NETWORK`, the edge id, the
source node, the target node, the segment id, and the probe digest hex, each followed
by a single `\n`. The signature binds the signer to the full edge — its endpoints and
its probed content — so a signature issued for one edge never verifies for a different
edge, even one relaying the same segment.

## Decision rules (per edge)

Evaluate each edge in this order and stop at the first rule that applies; that rule
names the edge's `status`:

1. `broken_edge` — the edge is not structurally sound (above).
2. `bad_probe` — the probe record is missing or invalid (above).
3. `unknown_signer` — the edge's `signer` names no key in the key ring.
4. `missing_signature` — there is no signature file for the edge id, or its contents
   do not base64url-decode.
5. `bad_signature` — the signature does not verify under the signer's key over the
   edge attestation message.
6. `attested` — otherwise.

## Merkle root

The attested edges are folded into a Merkle tree using RFC 6962 hashing. Order the
attested edges ascending by edge id and take each one's **edge attestation message
bytes** as its leaf input `d`. With `H` = SHA-256:

- the hash of a single leaf is `H(0x00 || d)`;
- the hash of an interior node with left hash `L` and right hash `R` is
  `H(0x01 || L || R)`;
- the Merkle root of an ordered list of `n` leaves is:
  - `H("")` (the SHA-256 of the empty string) when `n == 0`;
  - the single leaf hash when `n == 1`;
  - otherwise `H(0x01 || MTH(D[0:k]) || MTH(D[k:n]))`, where `k` is the **largest
    power of two strictly less than `n`**.

`merkle_root` in the report is the lowercase hex of this root.

## Response body

Canonical JSON: object keys sorted ascending by Unicode code point, compact separators
(`,` and `:` with no spaces), UTF-8, and exactly one trailing `\n`. Integer values are
bare decimal integers. The object always has these keys:

- `edges` — an array, sorted ascending by `edge`, of objects
  `{"edge":<id>,"segment":<segment>,"signer":<signer>,"source":<source>,"status":<status>,"target":<target>}`.
- `merkle_root` — the lowercase hex Merkle root of the attested edges.
- `network` — the configured `ATTEST_NETWORK`.
- `ok` — boolean, `true` only when there is at least one edge and every edge's status
  is `attested`.
- `summary` — an object mapping each status that occurs at least once to its integer
  count, keys sorted ascending (`{}` when there are no edges).

The same topology, probes, key ring, signatures, and network must always yield
byte-identical output.
