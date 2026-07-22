The `jwtaudit` tool under `/app` is what we run over a snapshot of the Locksmith
service to decide which issued tokens are actually usable and whether every sealed
lease still belongs to a live token. It loads the published key set, verifies each
token's signature against the right key, checks the issuer and the token's validity
window, and then reconciles each sound token against the sealed lease store before
printing a single JSON audit report. A rebase went sideways and left the Go in
pieces: it does not compile right now, and the parts that rebuild the signed input,
choose the verification algorithm, and authenticate the leases are all wrong.

Get it building and producing the correct report for any snapshot. The key-set and
lease formats, the exact order the token checks run in, how leases are matched and
what counts as an orphan, and the precise JSON the tool must print are all in
`/app/docs/audit-contract.md` — follow that. Build it with `make` so the binary lands
at `/app/bin/jwtaudit`; there is a shipped sample snapshot under `/app/data` (a key
set, some tokens, the sealed leases, and the lease key) you can run it against.

One thing to be careful about: a token does not get to choose how it is verified. The
algorithm is whatever the key is registered for in the key set; a token whose header
asks for a different algorithm, or for no signature at all, must not be allowed to
slip through by having its header believed.
