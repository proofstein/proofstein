<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

/**
 * Shelves of parcel records.
 *
 * Shelves are resolved by the name in the config file, so adding one does not
 * mean touching bin/.
 */
final class Shelf
{
    /** Shelf names as they appear in config/parcel-desk.ini. */
    private const array SHELVES = [
        'sealed-memory' => Sealing::class,
        'sealed-spool' => Sealing::class,
    ];

    /** @var array<string, string> */
    private array $records = [];

    private function __construct(private readonly Sealing $sealer)
    {
    }

    /** Resolve a shelf by config name. */
    public static function open(string $name, string $secret): self
    {
        $sealer = self::SHELVES[$name] ?? throw new \InvalidArgumentException("shelf: unknown shelf {$name}");
        return new self(new $sealer($secret)); //@PS +php-l3-wrapper
    }

    /** Seal a parcel record and file it under its reference. */
    public function put(string $reference, string $record): string
    {
        return $this->records[$reference] = $this->sealer->seal($record, $reference); //@PS php-l3-wrapper|AES-256-GCM|3|algorithm|AEAD reached only through the shelf table; its helper is in src/Sealing.php
    }

    public function get(string $reference): ?string
    {
        $wire = $this->records[$reference] ?? null;
        return $wire === null ? null : $this->sealer->open($wire, $reference);
    }
}
