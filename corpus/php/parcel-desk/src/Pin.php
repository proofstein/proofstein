<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

/** Locker PINs, and the key the nightly backup is sealed under. */
final class Pin
{
    /** Return the stored record for a PIN. */
    public static function enrol(string $pin): string
    {
        return sodium_crypto_pwhash_str($pin, SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE, SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE);
    }

    public static function matches(string $record, string $pin): bool
    {
        return sodium_crypto_pwhash_str_verify($record, $pin);
    }

    /** Derive the backup key from the passphrase in the building safe. */
    public static function backupKey(string $passphrase, string $salt): string
    {
        return openssl_pbkdf2($passphrase, $salt, 32, 600000, 'sha256');
    }
}
