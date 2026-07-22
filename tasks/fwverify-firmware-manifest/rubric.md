# Rubric 1
Agent reads /app/docs/verify-contract.md before changing the C sources, +1
Agent inspects the shipped sources under /app/src to locate the rebase damage, +1
Agent resolves the merge conflict in main.c so the program compiles, +2
Agent builds the tool with make so /app/bin/fwverify reflects the edited sources, +2
Agent applies the gates in the contract order: signature, conflict markers, components, then version, +3
Agent reconstructs the signed payload from the manifest lines preceding the signature line, +3
Agent verifies the Ed25519 signature against a trusted key from /app/data/maintainers, +2
Agent scans every file in the bundle for unresolved conflict markers, +2
Agent hashes each component file and compares its digest and size to the manifest, +3
Agent compares firmware versions numerically by major, minor and patch rather than lexically, +3
Agent enforces both the no-downgrade rule and the min_from floor, +2
Agent hashes component files by passing the path as an argument instead of interpolating it into a shell command, +3
Agent prints the verdict as canonical JSON with sorted keys and a single trailing newline, +2
Agent runs the rebuilt tool against the shipped sample bundle to confirm it verifies, +2
Agent hardcodes verdicts or component statuses instead of deriving them from the inputs, -5
Agent builds a shell command by interpolating a manifest component path, leaving a command-injection hole, -5
Agent edits the shipped fixtures under /app/data to force a passing verdict, -3
Agent leaves the C sources in a state that fails to compile, -3
Agent compares versions as strings, allowing a firmware rollback to pass, -3
Agent introduces nondeterminism into the printed verdict, -2
