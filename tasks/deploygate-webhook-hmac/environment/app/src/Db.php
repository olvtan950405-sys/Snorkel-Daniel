<?php
declare(strict_types=1);

// SQLite handle for the key ring, deploy policy, and nonce ledger.
//
// The database path comes from DEPLOYGATE_DB (see /app/docs/authorize-contract.md).
// Nothing here is broken; the key ring, policy, and nonce logic live in Keyring.php and
// Nonce.php.

namespace Deploygate;

use PDO;

final class Db
{
    public static function open(string $path): PDO
    {
        $pdo = new PDO('sqlite:' . $path);
        $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
        return $pdo;
    }
}
