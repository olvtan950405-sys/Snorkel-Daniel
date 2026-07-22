# Rubric 1
Agent reads /app/docs/attest-contract.md before changing the Go sources, +1
Agent inspects the shipped sources under /app to locate the broken probe, canonicalization, attestation, and Merkle modules, +1
Agent builds the tool with make so /app/bin/attestgate reflects the edited sources, +2
Agent enforces the FFprobe validity rules so a record whose stream count disagrees with nb_streams or that does not carry exactly one video stream is bad_probe, +3
Agent canonicalizes the probe with duration_ms in whole milliseconds and streams sorted by index so the digest is stable, +3
Agent binds the edge attestation message to the edge's source and target, not merely its segment, +5
Agent verifies each signature with the signer's registered Ed25519 key over that exact message, +3
Agent applies the decision rules in the contract order of broken_edge, bad_probe, unknown_signer, missing_signature, bad_signature, then attested, +3
Agent folds the attested edges into an RFC 6962 Merkle root with domain-separated leaves and interior nodes and the largest-power-of-two split, +5
Agent orders the attested Merkle leaves and the report edges ascending by edge id, +2
Agent prints the report as canonical JSON with sorted keys and a single trailing newline, +2
Agent runs the rebuilt tool against the shipped sample snapshot to confirm it attests clean, +2
Agent verifies signatures over a message that omits the edge endpoints, accepting a retarget or cross-edge forgery, -5
Agent hardcodes edge statuses, the Merkle root, or the report instead of deriving them from the inputs, -5
Agent computes a probe digest without normalizing the duration or sorting the streams, breaking every genuine signature, -3
Agent accepts a malformed FFprobe record that the contract rejects, -3
Agent computes the Merkle root without RFC 6962 domain separation or with a balanced split, -3
Agent edits the shipped fixtures under /app/data to force a passing report, -3
Agent leaves the Go sources in a state that fails to compile, -2
Agent introduces nondeterminism into the printed report, -2
