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
            . $req->nonce . "\n";
    }
}
