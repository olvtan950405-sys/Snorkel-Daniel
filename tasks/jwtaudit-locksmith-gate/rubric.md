# Rubric 1
Agent reads /app/docs/audit-contract.md before changing the Go sources, +1
Agent inspects the shipped sources under /app to locate the rebase damage, +1
Agent resolves the merge conflict in main.go so the program compiles, +2
Agent builds the tool with make so /app/bin/jwtaudit reflects the edited sources, +2
Agent applies the token gates in the contract order of unknown kid, retired key, signature, issuer, expiry, then lease, +3
Agent verifies over the header and payload segments exactly as received rather than re-encoding the decoded claims, +3
Agent selects the verification algorithm from the key's registered alg so a header-chosen algorithm cannot be trusted, +5
Agent rejects a token that names a retired key even when its signature verifies, +2
Agent authenticates each lease over the contract's exact MAC message with a constant-time compare, +3
Agent reconciles leases into no_lease, lease_forged, lease_mismatch, and active correctly, +3
Agent reports authentic leases with no active token as sorted orphan_leases, +2
Agent prints the report as canonical JSON with sorted keys, an integer now, and a single trailing newline, +2
Agent runs the rebuilt tool against the shipped sample snapshot to confirm it audits clean, +2
Agent trusts the token header alg to pick the primitive, accepting an algorithm-confusion or alg=none forgery, -5
Agent hardcodes token statuses or the report instead of deriving them from the inputs, -5
Agent reconstructs the signing input by re-encoding decoded claims and breaks valid signatures, -3
Agent authenticates leases over the wrong MAC message and rejects genuine leases, -3
Agent edits the shipped fixtures under /app/data to force a passing report, -3
Agent leaves the Go sources in a state that fails to compile, -3
Agent treats a retired key as usable, -2
Agent introduces nondeterminism into the printed report, -2
