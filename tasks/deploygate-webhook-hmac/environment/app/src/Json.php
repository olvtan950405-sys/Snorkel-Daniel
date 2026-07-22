<?php
declare(strict_types=1);

// Canonical JSON encoding of the decision object.
//
// The decision is a flat object of scalar values; the contract requires keys sorted
// ascending, compact separators, non-ASCII escaped, and slashes left unescaped, with a
// single trailing newline. This module is correct.

namespace Deploygate;

final class Json
{
    /**
     * @param array<string,mixed> $obj
     */
    public static function canonical(array $obj): string
    {
        ksort($obj, SORT_STRING);
        return json_encode($obj, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n";
    }
}
