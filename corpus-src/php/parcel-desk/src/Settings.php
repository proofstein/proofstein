<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

/** Runtime settings, read from config/parcel-desk.ini. */
final readonly class Settings
{
    private function __construct(
        public string $shelf,
        public string $recordCipher,
        public string $slipSignature,
        public string $keyFile,
    ) {
    }

    public static function load(string $path): self
    {
        $values = is_file($path) ? parse_ini_file($path, true) : false;
        if ($values === false) {
            throw new \RuntimeException("settings: cannot read {$path}");
        }

        return new self(
            shelf: $values['desk']['shelf'] ?? 'sealed-memory',
            recordCipher: $values['crypto']['record_cipher'] ?? '',
            slipSignature: $values['crypto']['slip_signature'] ?? '',
            keyFile: $values['crypto']['key_file'] ?? '',
        );
    }
}
