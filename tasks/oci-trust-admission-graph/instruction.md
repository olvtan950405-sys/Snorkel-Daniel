The `oci-trust` worker under `/app` is what the release team runs to reproduce, offline,
the trust decision the live Fastify `/v1/admission/oci` endpoint makes for a single
container release. It reads one incident case from the mirrored corpus — a candidate
release, the signed Git tag retrieved for it, the remote ref advertisement, the image
attestation, and the repository's server-side hooks — plus the trusted signer key ring,
and prints one JSON decision. Given a second argument it also writes a Graphviz DOT graph
of the trust evidence. A half-finished rewrite left it admitting releases it must reject:
after a release incident, a forged spec was admitted because the worker followed the
mutable remote tag instead of the signed tag, honoured a rolled-over signing key, skipped
the server-side hook checks, and rendered a trust graph missing most of its evidence.

Get it producing the correct decision and the correct graph for any case and key ring. The
case format, the trusted key ring format, the canonical string a tag signature covers, the
decision rules and the exact order they run in, the exact JSON the tool must print, and the
exact DOT the tool must write are all specified in `/app/docs/trust-contract.md` — follow
it. The tool is invoked as `oci-trust <case.json> [graph.dot]` and its key ring path is
driven by the environment, with the default given in the contract; run `make` in `/app` to
confirm the sources still parse. There is a shipped sample case and key ring under
`/app/data` you can run it against.

Two things to be careful about. The signed tag object is the trust anchor: a mutable remote
ref that advertises a different commit than the signed tag, or a release that claims a
different repo, tag, or commit than the signed tag, must never be admitted — the signature
binds the target commit, so a tag moved after signing can never be made to verify. And a
signing key is valid only while it is active: once a key has been rolled over, a tag bearing
its `signer_key_id` — even with an otherwise perfect signature — must not admit a release.
