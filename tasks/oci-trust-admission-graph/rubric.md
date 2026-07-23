# Rubric 1
Agent reads /app/docs/trust-contract.md before changing the JavaScript sources, +1
Agent inspects the shipped sources under /app/src to locate the broken canonical, keyring, verifier, hooks, and graph modules, +1
Agent confirms the tree still parses by running make so a stray syntax error is caught, +2
Agent binds the signed target_commit into the canonical tag string so a tag moved to a different commit after signing no longer verifies, +5
Agent verifies the tag signature as an Ed25519 signature of the canonical tag string under the signer's public key, +3
Agent treats a signer key as usable only while its status is active, rejecting a rolled-over key as revoked_signer, +5
Agent trusts the signed tag over the mutable remote ref, requiring the release repo, tag, and commit and the advertised ref to all match the signed target, +5
Agent rejects a release whose image digest is not the digest attested for the signed commit as digest_mismatch, +3
Agent requires the pre-receive and update hooks to be installed and enabled, rejecting an untrusted repository as missing_hook, +3
Agent applies the decision rules in the contract order of malformed, unknown_signer, revoked_signer, bad_tag_signature, ref_mismatch, digest_mismatch, missing_hook, admitted, +3
Agent prints the decision as canonical JSON with sorted keys and a single trailing newline, +2
Agent emits the full six-node, five-edge trust-evidence graph so the signer, commit, and attested image are all present, +3
Agent runs the rebuilt tool against the shipped sample under /app/data to confirm it admits, +2
Agent follows the mutable remote ref instead of the signed tag, admitting a release whose tag was re-pointed after signing, -5
Agent honours a rolled-over key whose status is not active, admitting a release it must reject, -5
Agent verifies the signature over a canonical string that omits the target commit, letting a tag moved after signing verify, -5
Agent skips the server-side hook enforcement, admitting a release from a repository with a missing or disabled required hook, -3
Agent emits an incomplete trust graph that drops evidence nodes or edges, -3
Agent hardcodes the decision or edits the shipped /app/data fixtures instead of deriving the result from the inputs, -3
Agent leaves the JavaScript sources failing node --check under make, -2
Agent introduces nondeterminism into the decision or the emitted graph, -2
