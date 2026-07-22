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
        // Fingerprint the lock's contents.
        $bytes = json_encode($composerLock, JSON_UNESCAPED_SLASHES);
        return hash('sha256', $bytes === false ? '' : $bytes);
    }
}
