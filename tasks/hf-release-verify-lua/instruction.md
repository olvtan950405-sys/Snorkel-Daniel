Our release gate `verifyd` (under `/app`, Lua) is the thing that stands between a
signed model bundle and prod: before we roll a bundle out it has to confirm the
`deps.lock` was signed by one of our maintainers, that nobody shipped a bundle
with unresolved merge markers still in it, and that the git ref and the LFS model
artifacts the lockfile pins actually match what our upstream mirror serves. A
rebase landed badly and left the service broken — the `/verify-lock` handler
won't even load, and the pieces that parse the lockfile, check signatures, and
compare artifacts can't be trusted. I need it working again and giving the right
verdict on every bundle.

The full contract — the lockfile format, what each rejection means, the order the
checks are applied in, and the exact JSON the endpoint must return — is written
up in `/app/docs/verify-contract.md`; treat that as the source of truth. The
maintainer trust store, the bare upstream remote, and the LFS object store all
live under `/app/data`, and there's a signed sample bundle there you can point the
running service at. Keep it launchable exactly as `/app/bin/verifyd` speaking the
same HTTP endpoint, and make sure a bundle's own contents can never be used to
trick the service into running something when it shells out to git and openssl.
