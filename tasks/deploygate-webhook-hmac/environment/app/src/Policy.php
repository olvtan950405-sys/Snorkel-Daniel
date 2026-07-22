<?php
declare(strict_types=1);

// The deploy policy: the active allowed dependency fingerprint.
//
// See /app/docs/authorize-contract.md. This module is correct.

namespace Deploygate;

use PDO;

final class Policy
{
    public function __construct(private readonly PDO $pdo)
    {
    }

    /** The active policy fingerprint, or null when no row is active. */
    public function activeFingerprint(): ?string
    {
        $stmt = $this->pdo->query(
            'SELECT fingerprint FROM policy WHERE active = 1 ORDER BY rowid DESC LIMIT 1'
        );
        $row = $stmt->fetch();
        if ($row === false) {
            return null;
        }
        return (string) $row['fingerprint'];
    }
}
