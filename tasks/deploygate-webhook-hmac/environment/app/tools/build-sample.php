<?php
declare(strict_types=1);

// Builds the shipped sample under /app/data: a SQLite database (key ring with an active
// key and a rolled-over retired key, a deploy policy, and an empty nonce ledger) and a
// sample request that authorizes cleanly against it.
//
// This generator is self-contained and independent of the tool under repair: it computes
// the canonical fingerprint and HMAC directly, so the sample is a correct fixture no
// matter what state the src/ tree is in.

const DATA_DIR = '/app/data';
const DB_PATH = DATA_DIR . '/deploygate.db';
const REQ_PATH = DATA_DIR . '/sample-request.json';

/** Canonical dependency fingerprint: sorted "name@version" lines, each + "\n", SHA-256. */
function fingerprint(array $lock): string
{
    $lines = [];
    foreach (['packages', 'packages-dev'] as $k) {
        foreach (($lock[$k] ?? []) as $p) {
            $lines[] = $p['name'] . '@' . $p['version'];
        }
    }
    sort($lines, SORT_STRING);
    $content = '';
    foreach ($lines as $l) {
        $content .= $l . "\n";
    }
    return hash('sha256', $content);
}

function canonical(array $req, string $fp): string
{
    return "deploygate-authorize-v1\n"
        . $req['method'] . "\n"
        . $req['path'] . "\n"
        . $req['key_id'] . "\n"
        . $req['timestamp'] . "\n"
        . $req['nonce'] . "\n"
        . $fp . "\n";
}

@mkdir(DATA_DIR, 0755, true);
@unlink(DB_PATH);

$pdo = new PDO('sqlite:' . DB_PATH);
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
$pdo->exec('CREATE TABLE keys (key_id TEXT NOT NULL, secret_b64 TEXT NOT NULL, status TEXT NOT NULL)');
$pdo->exec('CREATE TABLE policy (fingerprint TEXT NOT NULL, active INTEGER NOT NULL)');
$pdo->exec('CREATE TABLE nonces (key_id TEXT NOT NULL, nonce TEXT NOT NULL, PRIMARY KEY (key_id, nonce))');

// The rolled-over key deploy-2025 is retired; deploy-2026 is the current active key.
$retiredSecret = str_repeat("\x11", 32);
$activeSecret = str_repeat("\x22", 32);
$ins = $pdo->prepare('INSERT INTO keys (key_id, secret_b64, status) VALUES (?, ?, ?)');
$ins->execute(['deploy-2025', base64_encode($retiredSecret), 'retired']);
$ins->execute(['deploy-2026', base64_encode($activeSecret), 'active']);

$lock = [
    'packages' => [
        ['name' => 'monolog/monolog', 'version' => '3.5.0',
         'source' => ['type' => 'git', 'reference' => 'a1b2c3'], 'time' => '2024-01-01T00:00:00+00:00'],
        ['name' => 'psr/log', 'version' => '3.0.0',
         'dist' => ['type' => 'zip', 'shasum' => 'deadbeef']],
    ],
    'packages-dev' => [
        ['name' => 'phpunit/phpunit', 'version' => '11.0.0'],
    ],
];

$fp = fingerprint($lock);
$pdo->prepare('INSERT INTO policy (fingerprint, active) VALUES (?, 1)')->execute([$fp]);

$request = [
    'method' => 'POST',
    'path' => '/v1/deploy/authorize',
    'key_id' => 'deploy-2026',
    'timestamp' => 1750000000,
    'nonce' => 'sample-nonce-001',
    'composer_lock' => $lock,
];
$request['signature'] = hash_hmac('sha256', canonical($request, $fp), $activeSecret);

file_put_contents(REQ_PATH, json_encode($request, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");

fwrite(STDOUT, "sample built: fingerprint=$fp now=1750000000\n");
