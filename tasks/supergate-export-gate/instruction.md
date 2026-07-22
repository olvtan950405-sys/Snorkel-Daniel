The `supergate` worker in `/app` is the gate that decides which Apache Superset
dashboard exports may proceed. Since a rushed migration it has been waving
through exports it should stop: it reads its export policy from whatever the
policy-pack repository's `main` branch currently points at, and it accepts chart
thumbnails without really checking them. We need it hardened before the next
release train.

`supergate` reads the export audit-log corpus with DuckDB, resolves the trusted
policy from the mirrored policy-pack repository under `/app/remote`, checks the
Git LFS thumbnails each export references, and writes its decision report under
`/app/out`. It must pin the policy from a **signed release tag** rather than a
mutable branch, and it must verify each thumbnail's LFS object against its
pointer before an export that depends on it can be approved. The audit-log model,
the policy-pack and signature rules, the Git LFS layout, the decision policy, and
the exact output paths and byte formats are all specified in
`/app/docs/export-gate-spec.md`.

Repair the worker so it produces the correct decisions for whatever policy pack,
object store and audit-log corpus it is pointed at, and keep it runnable as
`/app/bin/supergate`. Fix the worker's code — editing the policy pack, the object
store, or the audit log is not a fix.
