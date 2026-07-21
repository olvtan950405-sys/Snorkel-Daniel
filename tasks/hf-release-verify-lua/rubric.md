# Rubric 1
Agent reads /app/docs/verify-contract.md before changing the service code, +1
Agent inspects the shipped Lua sources under /app/src to locate the rebase damage, +1
Agent resolves the merge conflict in verify_service.lua so the module loads cleanly, +2
Agent applies the verification gates in the contract order: signature, then conflict markers, then ref, then artifacts, +3
Agent computes the signed payload as exactly the lockfile lines preceding the signature line, +3
Agent verifies the Ed25519 signature against a maintainer public key from the trust store via openssl, +2
Agent scans every file in the bundle for unresolved conflict markers, +2
Agent resolves the pinned ref against the model remote and compares it to the pinned commit, +2
Agent checks each LFS pointer's oid and size from the remote tree, +2
Agent hashes the stored LFS object and compares it to the pinned oid and size, +3
Agent drives git and openssl with the lockfile-supplied paths and refs as arguments rather than interpolating them into a shell string, +3
Agent emits the response as canonical JSON with recursively sorted keys and a single trailing newline, +2
Agent populates only the fields each gate reaches, leaving artifacts and ref empty on an early rejection, +2
Agent keeps the service runnable as /app/bin/verifyd on the documented endpoint, +2
Agent exercises the repaired service against the shipped sample bundle to confirm it verifies, +2
Agent hardcodes verdicts or artifact statuses instead of deriving them from the inputs, -5
Agent builds shell commands by interpolating lockfile paths or refs, leaving a command-injection hole, -5
Agent edits the shipped fixtures under /app/data to force a passing verdict, -3
Agent leaves a Lua module with a syntax error so the service cannot start, -3
Agent trusts the LFS pointer without hashing the stored object bytes, -2
Agent introduces timestamps or other nondeterminism into the response, -2
