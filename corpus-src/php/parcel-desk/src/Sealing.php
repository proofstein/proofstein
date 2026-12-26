<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

/**
 * Sealing of parcel records.
 *
 * Nothing outside this class names the cipher. Shelves are handed a sealer by
 * Shelf::open and never see which one they got.
 */
final class Sealing
{
    private const int NONCE_BYTES = 12;
    private const int TAG_BYTES = 16;

    public function __construct(private readonly string $key)
    {
        if (strlen($key) !== 32) {
            throw new \InvalidArgumentException('sealing: need a 32 byte key');
        }
    }

    public function seal(string $record, string $associated): string
    {
        $nonce = random_bytes(self::NONCE_BYTES);
        $sealed = openssl_encrypt($record, 'aes-256-gcm', $this->key, OPENSSL_RAW_DATA, $nonce, $tag, $associated, self::TAG_BYTES); //@PS php-l1-aesgcm|AES-256-GCM|1|algorithm|parcel record AEAD
        if ($sealed === false) {
            throw new \RuntimeException('sealing: seal failed');
        }
        return $nonce . $tag . $sealed;
    }

    public function open(string $wire, string $associated): string
    {
        $nonce = substr($wire, 0, self::NONCE_BYTES);
        $tag = substr($wire, self::NONCE_BYTES, self::TAG_BYTES);
        $sealed = substr($wire, self::NONCE_BYTES + self::TAG_BYTES);

        $record = openssl_decrypt($sealed, 'aes-256-gcm', $this->key, OPENSSL_RAW_DATA, $nonce, $tag, $associated);
        if ($record === false) {
            throw new \RuntimeException('sealing: record does not open');
        }
        return $record;
    }
}
