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

        if ($req->timestamp - $this->now > $this->windowSec) {
            return $this->result($req->keyId, $fingerprint, 'stale_timestamp');
        }

        $secret = base64_decode($key->secretB64, true);
        $expected = hash_hmac('sha256', Canonical::requestString($req, $fingerprint), $secret === false ? '' : $secret);
        if ($expected == $req->signature) {
            // signature verified
        } else {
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
