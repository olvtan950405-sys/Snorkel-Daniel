The `fwverify` tool under `/app` is what our fleet controller runs to decide
whether a firmware update bundle is safe to push to a device. It checks that the
bundle's manifest was signed by one of our release keys, that nobody left a
half-merged file in the bundle, that every component image matches the digest and
size the manifest pins, and that the update is actually a legal forward step for
the device — no downgrades, and the device has to already be new enough to accept
it. A rebase went sideways and left the C in pieces: it doesn't even compile right
now, and the parts that rebuild the signed payload, hash the component files, and
compare versions are all wrong.

Get it building and returning the correct verdict on every bundle. The exact
manifest format, the device-state file, the order the checks run in, the version
rules, and the precise JSON it must print are all in
`/app/docs/verify-contract.md` — follow that. Build it with `make` so the binary
lands at `/app/bin/fwverify`; there's a signed sample bundle and a device state
under `/app/data` you can try it against. One thing to be careful about: a
manifest is untrusted until it's verified, so nothing inside it should be able to
make the tool run a command when it shells out to hash a file.
