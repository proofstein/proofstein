<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

use OpenSSLAsymmetricKey;

/**
 * The desk's long-lived keys.
 *
 * Handover slips are signed with Ed25519. The P-256 key identifies the desk to
 * the building office, and the RSA key signs damage claims for the insurer,
 * whose portal verifies nothing newer.
 */
final readonly class Keys
{
    private function __construct(
        private string $slips,
        private OpenSSLAsymmetricKey $office,
        private OpenSSLAsymmetricKey $claims,
    ) {
    }

    /** Build a fresh key ring. Production desks load theirs from keys/. */
    public static function generate(): self
    {
        $slips = sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair()); //@PS php-l1-ed25519|Ed25519|1|algorithm|handover slip signing key, through ext-sodium
        $office = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']); //@PS php-l1-ecdsa|ECDSA-P256|1|algorithm|building office identity key, through ext-openssl
        $claims = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 3072]); //@PS php-l1-rsa|RSA-3072|1|algorithm|insurer claim signing key, through ext-openssl
        if ($office === false || $claims === false) {
            throw new \RuntimeException('keys: ' . openssl_error_string());
        }
        return new self($slips, $office, $claims);
    }

    /** Sign a handover slip. */
    public function signSlip(string $slip): string
    {
        return sodium_crypto_sign_detached($slip, $this->slips);
    }

    /** Sign a damage claim for the insurer. */
    public function signClaim(string $claim): string
    {
        if (!openssl_sign($claim, $signature, $this->claims, OPENSSL_ALGO_SHA256)) {
            throw new \RuntimeException('keys: ' . openssl_error_string());
        }
        return $signature;
    }

    /** The thumbprint the building office knows the desk by. */
    public function officeThumbprint(): string
    {
        $public = openssl_pkey_get_details($this->office)['key'];
        return hash('sha256', $public); //@PS php-l1-sha256|SHA-256|1|algorithm|building office key thumbprint
    }
}
