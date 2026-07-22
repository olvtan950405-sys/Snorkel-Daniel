#!/usr/bin/env bash
set -euo pipefail

# Repairs the five modules the half-finished rewrite left wrong:
#   - Lockfile.php   : derive the dependency fingerprint from the sorted "name@version"
#                      identities (ignoring volatile metadata and ordering), not from a
#                      hash of the whole lock document.
#   - Canonical.php  : bind the dependency fingerprint into the signed request string, so
#                      the signature covers the exact lock.
#   - Keyring.php    : treat a key as usable only while its status is `active`, so a
#                      rolled-over (retired/revoked) key is rejected.
#   - Nonce.php      : record the nonce durably and atomically (commit the transaction),
#                      so a replayed request is rejected.
#   - Authorizer.php : reject a timestamp outside the window in either direction, and
#                      compare signatures in constant time with hash_equals.
# Db.php, Json.php, Request.php, Policy.php, and bin/deploygate.php are already correct.

cd "${APP_DIR:-/app}"

cat > src/Lockfile.php <<'EOF_lockfile'
<?php
declare(strict_types=1);

// composer.lock dependency fingerprint.
//
// The fingerprint must depend only on the locked package identities, so that reformatting
// the lock or changing volatile metadata leaves it unchanged while a dependency change
// moves it. The exact construction is fixed by /app/docs/authorize-contract.md.

namespace Deploygate;

final class Lockfile
{
    /** @param array<string,mixed> $composerLock */
    public static function fingerprint(array $composerLock): string
    {
        $lines = [];
        foreach (['packages', 'packages-dev'] as $key) {
            $arr = $composerLock[$key] ?? [];
            if (!is_array($arr)) {
                continue;
            }
            foreach ($arr as $entry) {
                $lines[] = ((string) $entry['name']) . '@' . ((string) $entry['version']);
            }
        }
        sort($lines, SORT_STRING);
        $content = '';
        foreach ($lines as $line) {
            $content .= $line . "\n";
        }
        return hash('sha256', $content);
    }
}
EOF_lockfile

cat > src/Canonical.php <<'EOF_canonical'
<?php
declare(strict_types=1);

// The canonical request string a signature covers.
//
// The signature must cover the exact request; the canonical string binds the routing
// fields and the dependency fingerprint together. The exact seven-line layout is fixed
// by /app/docs/authorize-contract.md.

namespace Deploygate;

final class Canonical
{
    public static function requestString(Request $req, string $fingerprint): string
    {
        return "deploygate-authorize-v1\n"
            . $req->method . "\n"
            . $req->path . "\n"
            . $req->keyId . "\n"
            . $req->timestamp . "\n"
            . $req->nonce . "\n"
            . $fingerprint . "\n";
    }
}
EOF_canonical

cat > src/Keyring.php <<'EOF_keyring'
<?php
declare(strict_types=1);

// Signer key-ring lookup.
//
// A request names a key_id; the corresponding row in the `keys` table holds the raw HMAC
// secret (base64) and the key's status. A key is usable for verification only while it is
// active — after a rollover a retired or revoked key must no longer authorize deploys.
// See /app/docs/authorize-contract.md.

namespace Deploygate;

use PDO;

final class KeyEntry
{
    public function __construct(
        public readonly string $secretB64,
        public readonly bool $active,
    ) {
    }
}

final class Keyring
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    public function lookup(string $keyId): ?KeyEntry
    {
        $stmt = $this->pdo->prepare(
            'SELECT secret_b64, status FROM keys WHERE key_id = ? ORDER BY rowid ASC LIMIT 1'
        );
        $stmt->execute([$keyId]);
        $row = $stmt->fetch();
        if ($row === false) {
            return null;
        }
        return new KeyEntry((string) $row['secret_b64'], ((string) $row['status']) === 'active');
    }
}
EOF_keyring

cat > src/Nonce.php <<'EOF_nonce'
<?php
declare(strict_types=1);

// The seen-nonce ledger.
//
// A (key_id, nonce) pair may authorize a deploy at most once. `consume` records the pair
// and reports whether it was newly recorded; a pair already present means the request is a
// replay. The record must be made durably and atomically so that a replay arriving after
// the first authorization is rejected. See /app/docs/authorize-contract.md.

namespace Deploygate;

use PDO;
use PDOException;

final class Nonce
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    /** Returns true if (key_id, nonce) was newly recorded, false if it was already present. */
    public function consume(string $keyId, string $nonce): bool
    {
        // The (key_id, nonce) primary key makes the insert atomic: a duplicate raises a
        // constraint violation, which is exactly the replay case.
        $this->pdo->beginTransaction();
        try {
            $ins = $this->pdo->prepare('INSERT INTO nonces (key_id, nonce) VALUES (?, ?)');
            $ins->execute([$keyId, $nonce]);
            $this->pdo->commit();
            return true;
        } catch (PDOException $e) {
            $this->pdo->rollBack();
            return false;
        }
    }
}
EOF_nonce

cat > src/Authorizer.php <<'EOF_authorizer'
<?php
declare(strict_types=1);

// The deploy-webhook decision.
//
// Applies the decision rules of /app/docs/authorize-contract.md, in order, to one request
// against the key ring, deploy policy, and nonce ledger, and returns the decision object.

namespace Deploygate;

use PDO;

final class Authorizer
{
    private Keyring $keyring;
    private Policy $policy;
    private Nonce $nonces;

    public function __construct(
        PDO $pdo,
        private readonly int $now,
        private readonly int $windowSec,
    ) {
        $this->keyring = new Keyring($pdo);
        $this->policy = new Policy($pdo);
        $this->nonces = new Nonce($pdo);
    }

    /** @return array<string,mixed> */
    public function decide(Request $req): array
    {
        if (!$req->wellFormed) {
            return $this->result($req->rawKeyId ?? '', '', 'malformed');
        }

        $fingerprint = Lockfile::fingerprint($req->composerLock);

        $key = $this->keyring->lookup($req->keyId);
        if ($key === null) {
            return $this->result($req->keyId, $fingerprint, 'unknown_key');
        }
        if (!$key->active) {
            return $this->result($req->keyId, $fingerprint, 'revoked_key');
        }

        if (abs($this->now - $req->timestamp) > $this->windowSec) {
            return $this->result($req->keyId, $fingerprint, 'stale_timestamp');
        }

        $secret = base64_decode($key->secretB64, true);
        $expected = hash_hmac('sha256', Canonical::requestString($req, $fingerprint), $secret === false ? '' : $secret);
        if (!hash_equals($expected, $req->signature)) {
            return $this->result($req->keyId, $fingerprint, 'bad_signature');
        }

        $allowed = $this->policy->activeFingerprint();
        if ($allowed === null || $fingerprint !== $allowed) {
            return $this->result($req->keyId, $fingerprint, 'policy_mismatch');
        }

        if (!$this->nonces->consume($req->keyId, $req->nonce)) {
            return $this->result($req->keyId, $fingerprint, 'replayed');
        }

        return $this->result($req->keyId, $fingerprint, 'authorized');
    }

    /** @return array<string,mixed> */
    private function result(string $keyId, string $fingerprint, string $status): array
    {
        return [
            'authorized' => $status === 'authorized',
            'fingerprint' => $fingerprint,
            'key_id' => $keyId,
            'status' => $status,
        ];
    }
}
EOF_authorizer

# Lint the repaired tree so a stray syntax error is caught here too.
make -C "${APP_DIR:-/app}"
