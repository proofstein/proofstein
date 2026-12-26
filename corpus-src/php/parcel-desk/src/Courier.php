<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

use OpenSSLAsymmetricKey;

/**
 * The link to a courier's van.
 *
 * The desk and the van agree a key when the van arrives, and the manifest is
 * sealed under it. The key is gone when the van leaves.
 */
final readonly class Courier
{
    private function __construct(private OpenSSLAsymmetricKey $key)
    {
    }

    /** Generate the desk's half for one visit. */
    public static function open(): self
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_X25519]); //@PS php-l1-x25519|ECDH-X25519|1|algorithm|courier key agreement, through ext-openssl
        if ($key === false) {
            throw new \RuntimeException('courier: ' . openssl_error_string());
        }
        return new self($key);
    }

    /** The public half, in PEM form. */
    public function offer(): string
    {
        return openssl_pkey_get_details($this->key)['key'];
    }

    /** Derive the manifest key from the other side's public half. */
    public function agree(string $peer): string
    {
        $shared = openssl_pkey_derive($peer, $this->key);
        if ($shared === false) {
            throw new \RuntimeException('courier: ' . openssl_error_string());
        }
        return sodium_crypto_generichash($shared, 'parcel-desk manifest');
    }

    /** Seal a manifest for the van. */
    public static function sealManifest(string $key, string $manifest): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
        return $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($manifest, $nonce, $nonce, $key); //@PS php-l1-xchacha|XChaCha20-Poly1305|1|algorithm|courier manifest AEAD, through ext-sodium
    }
}
