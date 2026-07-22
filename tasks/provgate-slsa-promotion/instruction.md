The `provgate` tool under `/app` is what our release pipeline runs to decide
whether a build may be promoted from staging to production. It checks that the
build's provenance attestation was signed by one of our release keys, that the
attestation names a build system we actually trust, that nobody left a half-merged
file in the bundle, that every pinned artifact matches the digest and size the
attestation records, and that the promotion is a legal forward step for production
— no rollbacks, and production has to already be new enough to accept it. A rebase
went sideways and left the Go in pieces: it doesn't even compile right now, and the
parts that rebuild the signed payload, hash the artifacts, and compare versions are
all wrong.

Get it building and returning the correct verdict on every bundle. The exact
provenance format, the builder allowlist, the production-state file, the order the
checks run in, the version rules, and the precise JSON it must print are all in
`/app/docs/promote-contract.md` — follow that. Build it with `make` so the binary
lands at `/app/bin/provgate`; there's a signed sample bundle, an allowlist, and a
production state under `/app/data` you can try it against. One thing to be careful
about: a provenance is untrusted until it's verified, so nothing inside it should be
able to make the tool run a command when it shells out to hash an artifact.
