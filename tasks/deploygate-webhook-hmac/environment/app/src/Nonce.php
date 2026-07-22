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

final class Nonce
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    /** Returns true if (key_id, nonce) was newly recorded, false if it was already present. */
    public function consume(string $keyId, string $nonce): bool
    {
        $sel = $this->pdo->prepare('SELECT 1 FROM nonces WHERE key_id = ? AND nonce = ?');
        $sel->execute([$keyId, $nonce]);
        if ($sel->fetch() !== false) {
            return false;
        }

        $this->pdo->beginTransaction();
        $ins = $this->pdo->prepare('INSERT INTO nonces (key_id, nonce) VALUES (?, ?)');
        $ins->execute([$keyId, $nonce]);
        return true;
    }
}
