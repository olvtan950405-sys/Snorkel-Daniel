# Task Explanation — Repair a PHP Deploy-Webhook HMAC Authorization Gate

_Category: Security. Reviewer-facing; lives at the task root and is not shipped to the
agent (which sees only `instruction.md` and `/app/docs/authorize-contract.md`)._

## Origin and adaptation

The idea (`ideas/7.txt`) proposes fixing a live PHP webhook API (built-in web server +
PDO SQLite) with a broken `/v1/deploy/authorize` endpoint that authorizes replayed deploy
callbacks after a production key rollover because it mishandles timestamp windows,
compares signatures unsafely, records nonces outside a transaction, and fingerprints
`composer.lock` incompletely. The Terminus platform requires `allow_internet = false`, a
deterministic verifier, and no live server or version-sensitive runtime. This task keeps
the entire substance of the idea — HMAC verification against keys stored in the database,
key-rollover handling, timestamp replay windows, a stable `composer.lock` dependency
fingerprint, atomic nonce recording, and constant-time comparison — and casts it in the
proven house style: a subtly broken CLI that reproduces the endpoint's decision for one
request, graded byte-for-byte against an independent Python reimplementation. The
persistent SQLite database (key ring, deploy policy, nonce ledger) is real, so the nonce
transaction bug is exercised across two invocations exactly as it would be across two HTTP
callbacks. Everything the tool needs is PHP standard library (`hash_hmac`, `hash_equals`,
`pdo_sqlite`, `json_*`), so the build is fully offline.

## Difficulty Explanation

`deploygate` decides whether one authenticated deploy webhook may proceed: it validates
the request, looks up the signing key in the database, checks the key is still active,
checks the timestamp is fresh, verifies the HMAC signature over the exact request, checks
the locked dependency set against policy, and rejects replays — printing a canonical JSON
decision. A half-finished rewrite left the program **running but wrong** in five
independent, compounding ways:

1. `Lockfile.php` fingerprints the whole lock document (`json_encode` of everything,
   volatile `source`/`dist`/`time` fields and all) instead of the sorted `name@version`
   package identities, so a reformatted or reordered lock is treated as a different
   dependency set and the fingerprint bound into the signature is wrong.
2. `Canonical.php` builds the signed string from the routing fields **but omits the
   dependency fingerprint**, so the signature is not bound to the lock — a callback whose
   `composer.lock` was swapped after signing still verifies.
3. `Keyring.php` looks the key up by `key_id` but **ignores the `status` column**, so a
   retired/revoked key that survived a rollover is treated as active and still authorizes.
4. `Nonce.php` opens a transaction and inserts the nonce but **never commits**, so the
   record is rolled back when the process exits and the nonce is never actually stored —
   the same callback replays forever.
5. `Authorizer.php` checks the timestamp window in **one direction only** (future skew),
   accepting an arbitrarily old captured request, and compares the signature with `==`
   rather than the constant-time `hash_equals`.

The faults compound: the fingerprint bug and the binding bug both break every genuine
authorization for different reasons, and fixing four of the five still leaves a gate that
authorizes a rolled-over key, an old replay, or a repeated nonce. Because the decision is
graded byte-for-byte, an almost-right answer fails.

## Solution Explanation

This is fidelity to the contract (`authorize-contract.md`), not reverse engineering. The
agent derives the fingerprint from the sorted `name@version` identities of `packages` and
`packages-dev` (ignoring order and volatile metadata); binds that fingerprint together
with the tag, method, path, key id, timestamp, and nonce into the seven-line canonical
string; verifies the request's HMAC-SHA256 over exactly those bytes under the key's decoded
secret, compared with `hash_equals`; treats a key as usable only while its `status` is
`active`; rejects a timestamp when `abs(now - timestamp)` exceeds the window in either
direction; records the `(key_id, nonce)` pair atomically (a committed transaction over the
`(key_id, nonce)` primary key) only on success; applies the decision rules in the contract
order; and prints canonical JSON (sorted keys, one trailing newline). `make` lints the
tree so a syntax error is caught. All five modules must be corrected: each leaves a
distinct group of tests failing.

## Verification Explanation

The grader is black-box and never includes the PHP tool. For each case the Python kit
synthesizes a fresh SQLite key ring / deploy policy / nonce ledger and a webhook request,
runs `php /app/bin/deploygate.php`, and compares its stdout against an independent Python
reimplementation of the whole contract, byte for byte — the fingerprint, the canonical
string, the HMAC, and every decision rule are reimplemented in `deploykit`. HMAC secrets
are minted per case, so fixture-specific or hard-coded output cannot pass. The nonce ledger
is stateful, so the kit tracks the consumed set **in Python** rather than reading it back
from the database the tool just mutated: a tool that fails to record a nonce is caught when
the expected replay rejection does not happen. Dedicated security tests assert that a
retired key with a valid signature is `revoked_key`; that a lock swapped after signing, and
each tampered routing field, is `bad_signature`; that a reordered lock with different
volatile metadata but identical identities still authorizes with the same fingerprint; that
a past **and** a future out-of-window timestamp are `stale_timestamp`; that a replayed
nonce is `replayed` while a rejected attempt does not burn its nonce; and that a version
bump or an extra dependency is `policy_mismatch`. A randomized parity pass cycles every
decision kind and asserts both byte parity and full status coverage, and a
determinism/semantic-sensitivity pair rounds it out. The shipped tool runs but fails these;
each of the five faults alone breaks a distinct group (locally, with a faithful Python
stand-in for the fixed and each-single-bug tool: all-five-buggy fails 24 tests,
fingerprint alone 24, binding alone 13, key-status alone 2, nonce alone 1, window alone 1;
the fixed implementation passes all 38, 1 skipped container-only). The in-container PHP
`make` lint and run remain pending (no PHP toolchain on the authoring machine; the shared
crypto/canonical/decision logic and the SQLite schema, nonce persistence, and byte-exact
output were validated end-to-end in Python 3.14).
