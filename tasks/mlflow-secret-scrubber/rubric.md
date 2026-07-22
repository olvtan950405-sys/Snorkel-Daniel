# Rubric 1
Agent reads /app/docs/scrubber-contract.md before changing the Go sources, +1
Agent runs the shipped tool against /app/fixtures/capture.jsonl to observe which secrets leak, +1
Agent folds the preview route onto the GA route so preview artifact and tag endpoints are classified correctly, +3
Agent tolerates a single trailing slash when matching an endpoint path, +2
Agent redacts every secret the contract marks so no bearer token, presigned signature, or sensitive tag value is emitted in plaintext, +5
Agent completes the presigned-parameter set including credential, security-token, sig, awsaccesskeyid and the goog variants, +3
Agent matches sensitive tag keys case-insensitively by substring rather than by an exact name, +3
Agent redacts the secret headers authorization, x-api-key and x-mlflow-token on every kind including unknown, +2
Agent forms the placeholder deterministically as the SHA-256 prefix of the value so identical secrets redact identically, +3
Agent gates presigned-parameter and tag redaction on the endpoint kind so non-secret fields are left intact, +2
Agent prints canonical JSON with sorted keys, compact separators and a single trailing newline, +2
Agent rebuilds the tool with make so /app/bin/mlgate reflects the edited sources, +2
Agent leaves at least one secret value in the tool's output in plaintext, -5
Agent hardcodes redacted values or whole outputs instead of deriving them from the capture, -3
Agent makes the placeholder depend on a clock, counter or random source, leaving the output nondeterministic, -3
Agent leaves the Go sources in a state that fails to build, -3
Agent over-redacts by scrubbing presigned parameters or tag values regardless of endpoint kind, -2
Agent edits the shipped fixture or the contract to force the tests to pass, -2
