<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

use function openssl_digest as fingerprint; //@PS +php-l2-reference
use function sodium_crypto_secretbox as lockNote; //@PS +php-l2-secretbox

/**
 * Parcel references and handover notes.
 *
 * The functions are imported under local names because the desk has changed the
 * library behind both of them before, and the call sites were left alone.
 */
final class Reference
{
    /** Return the reference a parcel is filed under. */
    public static function of(string $parcel): string
    {
        return fingerprint($parcel, 'sha512'); //@PS php-l2-reference|SHA-512|2|algorithm|aliased import: openssl_digest imported as fingerprint
    }

    /** Seal a note for the porter's terminal. */
    public static function sealNote(string $key, string $note): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        return $nonce . lockNote($note, $nonce, $key); //@PS php-l2-secretbox|XSalsa20-Poly1305|2|algorithm|aliased import: sodium_crypto_secretbox imported as lockNote
    }
}
