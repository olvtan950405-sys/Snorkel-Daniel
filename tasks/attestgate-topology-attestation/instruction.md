The `attestgate` tool under `/app` is what the RelayCast audit team runs to reproduce
the signed topology attestation for a snapshot of the relay network. It loads the
GraphML topology, and for each relay edge it takes the FFprobe summary of the segment
that edge carried, reduces that summary to a stable canonical form, verifies the relay
operator's Ed25519 signature over the edge, and finally folds every attested edge into a
single Merkle root — printing one JSON provenance report. A half-finished rewrite left it
in a bad state: it still builds, but it waves through malformed FFprobe records,
canonicalizes the packet metadata inconsistently, does not bind the signatures to the
edges' endpoints, and computes the Merkle root the wrong way, so the report it prints does
not match the digests in the incident report.

Get it producing the correct report for any snapshot. The GraphML and FFprobe formats,
the exact probe canonicalization, the per-edge decision rules and the order they run in,
the byte-for-byte edge attestation message a signature covers, the Merkle construction,
and the precise JSON the tool must print are all specified in
`/app/docs/attest-contract.md` — follow it. Build with `make` so the binary lands at
`/app/bin/attestgate`; there is a shipped sample snapshot under `/app/data` (a topology,
the probe records, the signer key ring, and the per-edge signatures) you can run it
against. Configuration is read from the environment, with the defaults given in the
contract.

One thing to be careful about: a relay signature attests to a specific edge, not just to
a segment. The message a signature covers must bind the edge's endpoints, so a signature
issued for one hop can never be made to stand in for a different hop that happens to carry
the same segment.
