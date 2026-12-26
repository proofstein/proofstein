<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

/**
 * Sample parcels for a new installation's database.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. SEED here is the database seed;
 * nothing in this file encrypts anything.
 */
final class Seed
{
    public const array SEED = [
        ['to' => 'Reception', 'shelf' => 'A1', 'weight' => 0.4],
        ['to' => 'Facilities', 'shelf' => 'A2', 'weight' => 6.5],
    ];

    /** The sample rows, one line each, for the import tool. */
    public static function lines(): string
    {
        $lines = array_map(
            static fn (array $row): string => "{$row['to']};{$row['shelf']};{$row['weight']}",
            self::SEED,
        );
        return implode("\n", $lines);
    }
}
