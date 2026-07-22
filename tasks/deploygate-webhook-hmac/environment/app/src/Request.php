<?php
declare(strict_types=1);

// Deploy-webhook request parsing and well-formedness checks.
//
// A request is the JSON object described in /app/docs/authorize-contract.md. This module
// loads it and decides whether it is well-formed; a request that is not well-formed is
// reported as `malformed`. This module is correct — the composer.lock fingerprint,
// the signed string, key lookup, timestamp window, and nonce ledger live elsewhere.

namespace Deploygate;

final class Request
{
    public string $method = '';
    public string $path = '';
    public string $keyId = '';
    public int $timestamp = 0;
    public string $nonce = '';
    public string $signature = '';
    /** @var array<string,mixed> */
    public array $composerLock = [];

    /** The raw key_id as decoded (for echoing), or null when absent/not a string. */
    public ?string $rawKeyId = null;

    public bool $wellFormed = false;

    public static function load(string $file): self
    {
        $req = new self();
        $raw = @file_get_contents($file);
        if ($raw === false) {
            return $req;
        }
        $data = json_decode($raw, true, 64, JSON_BIGINT_AS_STRING);
        if (!is_array($data) || !self::isJsonObject($data)) {
            return $req;
        }

        // key_id is echoed in the response whenever it is a string, even if the request
        // is otherwise malformed.
        if (isset($data['key_id']) && is_string($data['key_id'])) {
            $req->rawKeyId = $data['key_id'];
        }

        if (!self::nonEmptyString($data, 'method')) {
            return $req;
        }
        if (!self::nonEmptyString($data, 'path')) {
            return $req;
        }
        if (!self::nonEmptyString($data, 'key_id')) {
            return $req;
        }
        if (!array_key_exists('timestamp', $data) || !self::isInt($data['timestamp'])) {
            return $req;
        }
        if (!self::nonEmptyString($data, 'nonce')) {
            return $req;
        }
        if (!self::nonEmptyString($data, 'signature')) {
            return $req;
        }
        if (!array_key_exists('composer_lock', $data)
            || !is_array($data['composer_lock'])
            || !self::isJsonObject($data['composer_lock'])) {
            return $req;
        }
        if (!self::validLockArrays($data['composer_lock'])) {
            return $req;
        }

        $req->method = $data['method'];
        $req->path = $data['path'];
        $req->keyId = $data['key_id'];
        $req->timestamp = (int) $data['timestamp'];
        $req->nonce = $data['nonce'];
        $req->signature = $data['signature'];
        $req->composerLock = $data['composer_lock'];
        $req->wellFormed = true;
        return $req;
    }

    /** A decoded JSON object is an associative (non-list) PHP array, or an empty array. */
    private static function isJsonObject(array $a): bool
    {
        return $a === [] || !array_is_list($a);
    }

    private static function nonEmptyString(array $data, string $key): bool
    {
        return isset($data[$key]) && is_string($data[$key]) && $data[$key] !== '';
    }

    private static function isInt(mixed $v): bool
    {
        return is_int($v);
    }

    /** @param array<string,mixed> $lock */
    private static function validLockArrays(array $lock): bool
    {
        foreach (['packages', 'packages-dev'] as $key) {
            if (!array_key_exists($key, $lock)) {
                continue;
            }
            $arr = $lock[$key];
            if (!is_array($arr) || ($arr !== [] && !array_is_list($arr))) {
                return false;
            }
            foreach ($arr as $entry) {
                if (!is_array($entry) || self::isList($entry)) {
                    return false;
                }
                if (!self::nonEmptyString($entry, 'name') || !self::nonEmptyString($entry, 'version')) {
                    return false;
                }
            }
        }
        return true;
    }

    private static function isList(array $a): bool
    {
        return $a !== [] && array_is_list($a);
    }
}
