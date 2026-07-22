# Rubric 1
Agent runs the shipped supergate worker and inspects its export decisions before editing code, +1
Agent reads /app/docs/export-gate-spec.md before implementing the repairs, +1
Agent pins the policy from a signed release tag instead of the mutable main branch head, +3
Agent verifies each release tag's Ed25519 signature against the trusted key and ignores forged or unsigned tags, +5
Agent excludes pre-release tag names and orders release tags by numeric version precedence, +2
Agent verifies Git LFS thumbnails by hashing the stored object against the pointer's sha256 oid and size, +5
Agent reduces the audit-log corpus by the peak scanned rows per request rather than summing retries, +3
Agent collects the distinct non-empty thumbnail set per request and treats a missing object as unverified, +2
Agent applies the decision priority order and an inclusive row budget as specified, +3
Agent writes canonical, request-sorted export-decisions.json, summary.txt and per-rejection stanzas at the specified paths, +2
Agent keeps the worker runnable as /app/bin/supergate and rebuilds the sources before finishing, +2
Agent trusts a branch head or an unverified tag as the policy source, -5
Agent verifies thumbnails by size alone or trusts the pointer's own oid without hashing the stored object, -3
Agent hardcodes policy fields, decisions, or thumbnail verdicts into the worker, -5
Agent edits the policy pack, LFS objects, audit-log corpus or trusted key to force outcomes, -3
Agent introduces timestamps, randomness or other nondeterminism into the artifacts, -2
Agent finishes with TypeScript sources that fail to compile, -3
