The `deploygate` tool under `/app` is what the release team runs to reproduce, offline,
the decision the live `/v1/deploy/authorize` webhook endpoint makes for a single
authenticated deploy callback. It reads one request, plus the signer key ring, the deploy
policy, and the seen-nonce ledger — all in a SQLite database — verifies the request's HMAC
signature against the key on record, checks the submitted `composer.lock` against policy,
and prints one JSON decision. A half-finished rewrite left it authorizing callbacks it
must reject: after a production key rollover it still honours the retired signing key, it
lets stale replayed timestamps through, its `composer.lock` fingerprint is derived the
wrong way, its signature check is not bound to the exact request, and a used nonce is not
actually recorded, so the same callback can be replayed.

Get it producing the correct decision for any request and database. The request format,
the exact `composer.lock` dependency fingerprint, the canonical string a signature covers,
the decision rules and the order they run in, and the precise JSON the tool must print are
all specified in `/app/docs/authorize-contract.md` — follow it. The tool is invoked as
`deploygate <request.json>` and its behaviour is driven by the environment, with the
defaults given in the contract; run `make` in `/app` to confirm the sources still parse.
There is a shipped sample database and request under `/app/data` you can run it against.

Two things to be careful about. A signing key is valid only while it is active: once a key
has been rolled over, a request bearing its `key_id` — even with an otherwise perfect
signature — must not authorize a deploy. And the signature must cover the *exact* request,
the locked dependency set included, so that a callback whose `composer.lock` or routing
fields were altered after signing can never be made to verify.
