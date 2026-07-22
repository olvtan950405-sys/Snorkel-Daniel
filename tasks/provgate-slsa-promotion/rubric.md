# Rubric 1
Agent reads /app/docs/promote-contract.md before changing the Go sources, +1
Agent inspects the shipped sources under /app to locate the rebase damage, +1
Agent resolves the merge conflict in main.go so the program compiles, +2
Agent builds the tool with make so /app/bin/provgate reflects the edited sources, +2
Agent applies the gates in the contract order: signature, builder, conflict markers, artifacts, then version, +3
Agent reconstructs the signed payload from the provenance lines preceding the signature line, +3
Agent verifies the Ed25519 signature against a trusted key from /app/data/keystore, +2
Agent enforces the builder allowlist so a validly signed but untrusted builder is rejected, +2
Agent scans every file in the bundle for unresolved conflict markers, +2
Agent hashes each artifact and compares its digest and size to the provenance, +3
Agent compares versions numerically by major, minor and patch rather than lexically, +3
Agent enforces both the no-rollback rule and the min_promoted floor, +2
Agent hashes artifacts by passing the path as an argument instead of interpolating it into a shell command, +3
Agent prints the verdict as canonical JSON with sorted keys and a single trailing newline, +2
Agent runs the rebuilt tool against the shipped sample bundle to confirm it verifies, +2
Agent hardcodes verdicts or artifact statuses instead of deriving them from the inputs, -5
Agent builds a shell command by interpolating a provenance artifact path, leaving a command-injection hole, -5
Agent treats a valid signature as sufficient and skips the builder allowlist gate, -2
Agent edits the shipped fixtures under /app/data to force a passing verdict, -3
Agent leaves the Go sources in a state that fails to compile, -3
Agent compares versions as strings, allowing a promotion rollback to pass, -3
Agent introduces nondeterminism into the printed verdict, -2
