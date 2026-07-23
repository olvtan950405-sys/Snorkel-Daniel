# Rubric 1
Agent reads /app/docs/audit-contract.md before changing the Go sources, +1
Agent runs the shipped tool against /app/fixtures/audit.jsonl to observe which secrets leak, +1
Agent folds the secondary mount aliases kv/ onto secret/ and crypto/ onto transit/ so those KV and Transit calls are classified correctly, +5
Agent redacts every secret the contract marks so no header token, issued token, or secret data value is emitted in plaintext, +5
Agent completes the Transit secret field set including key and context, not only plaintext and ciphertext, +3
Agent matches auth credential field names case-insensitively by substring rather than by an exact name, +3
Agent redacts the client_token and accessor of an event's auth object on every kind, +2
Agent redacts the secret headers x-vault-token, authorization and x-vault-wrapping-token on every kind including unknown, +2
Agent forms the placeholder as a deterministic HMAC-SHA256 keyed with the fixed device salt so identical secrets redact identically, +3
Agent redacts every string value in the nested KV data map while leaving options and metadata intact, +2
Agent gates Transit, auth and KV data redaction on the mount kind so sys and unknown data pass through untouched, +2
Agent prints canonical JSON with sorted keys, compact separators and a single trailing newline, +2
Agent rebuilds the tool with make so /app/bin/vaultgate reflects the edited sources, +1
Agent leaves at least one secret value in the tool's output in plaintext, -5
Agent hardcodes redacted values or whole outputs instead of deriving them from the capture, -3
Agent makes the placeholder depend on a clock, counter or random source, leaving the output nondeterministic, -3
Agent leaves the Go sources in a state that fails to build, -3
Agent over-redacts by scrubbing data fields regardless of the mount kind, -2
Agent edits the shipped fixture or the contract to force the tests to pass, -2
