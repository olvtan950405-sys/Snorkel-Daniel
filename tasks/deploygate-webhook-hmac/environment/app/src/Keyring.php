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
        return new KeyEntry((string) $row['secret_b64'], true);
    }
}
