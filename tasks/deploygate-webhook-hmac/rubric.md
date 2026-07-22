# Rubric 1
Agent reads /app/docs/authorize-contract.md before changing the PHP sources, +1
Agent inspects the shipped sources under /app/src to locate the broken lockfile, canonical, keyring, nonce, and authorizer modules, +1
Agent confirms the tree still parses by running make so a stray syntax error is caught, +2
Agent derives the composer.lock fingerprint from the sorted name@version identities of packages and packages-dev, ignoring ordering and volatile metadata, +3
Agent binds the dependency fingerprint and the routing fields into the canonical request string the signature covers, +5
Agent verifies the provided signature as the HMAC-SHA256 of that canonical string under the key's decoded secret, +3
Agent compares the expected and provided signatures with a constant-time comparison, +2
Agent rejects a request bearing a non-active (rolled-over) key as revoked_key even when its signature is otherwise valid, +5
Agent rejects a timestamp outside the window in either direction as stale_timestamp, +3
Agent records the nonce durably and atomically on authorization so a replay is rejected, and never on a rejected attempt, +3
Agent applies the decision rules in the contract order of malformed, unknown_key, revoked_key, stale_timestamp, bad_signature, policy_mismatch, replayed, authorized, +3
Agent prints the decision as canonical JSON with sorted keys and a single trailing newline, +2
Agent runs the rebuilt tool against the shipped sample under /app/data to confirm it authorizes, +2
Agent verifies the signature over a canonical string that omits the lock fingerprint, letting a tampered composer.lock authorize, -5
Agent honours a rolled-over key whose status is not active, authorizing a deploy it must reject, -5
Agent derives the fingerprint from the raw lock bytes or without sorting, so reformatting or reordering the lock changes it, -3
Agent checks the timestamp window in only one direction, accepting arbitrarily old replayed callbacks, -3
Agent fails to record the nonce atomically, so an identical callback replayed afterwards is authorized again, -3
Agent hardcodes the decision or fingerprint, or edits the shipped /app/data fixtures, instead of deriving the result from the inputs, -3
Agent leaves the PHP sources failing to parse under make, -2
Agent introduces nondeterminism or burns a nonce on a rejected request, -2
