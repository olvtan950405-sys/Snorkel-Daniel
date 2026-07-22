<?php
declare(strict_types=1);

// deploygate — reproduce the deploy-webhook authorization decision for one request.
//
// Usage: deploygate <request.json>
// See /app/docs/authorize-contract.md for the full contract. Configuration is read from
// the environment (DEPLOYGATE_DB, DEPLOYGATE_NOW, DEPLOYGATE_WINDOW_SEC).

namespace Deploygate;

require __DIR__ . '/../src/Db.php';
require __DIR__ . '/../src/Json.php';
require __DIR__ . '/../src/Request.php';
require __DIR__ . '/../src/Lockfile.php';
require __DIR__ . '/../src/Canonical.php';
require __DIR__ . '/../src/Keyring.php';
require __DIR__ . '/../src/Policy.php';
require __DIR__ . '/../src/Nonce.php';
require __DIR__ . '/../src/Authorizer.php';

function main(array $argv): int
{
    if (count($argv) < 2) {
        fwrite(STDERR, "usage: deploygate <request.json>\n");
        return 2;
    }

    $dbPath = getenv('DEPLOYGATE_DB');
    if ($dbPath === false || $dbPath === '') {
        $dbPath = '/app/data/deploygate.db';
    }

    $nowEnv = getenv('DEPLOYGATE_NOW');
    $now = ($nowEnv === false || $nowEnv === '') ? time() : (int) $nowEnv;

    $windowEnv = getenv('DEPLOYGATE_WINDOW_SEC');
    $window = ($windowEnv === false || $windowEnv === '') ? 300 : (int) $windowEnv;

    $req = Request::load($argv[1]);

    $pdo = Db::open($dbPath);
    $authorizer = new Authorizer($pdo, $now, $window);
    $decision = $authorizer->decide($req);

    fwrite(STDOUT, Json::canonical($decision));
    return 0;
}

exit(main($argv));
