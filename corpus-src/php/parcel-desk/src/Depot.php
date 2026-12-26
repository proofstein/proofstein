<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

/**
 * How full the main depot is.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The include below is this
 * project's own file of shelf counts.
 */
final class Depot
{
    /** How many more parcels fit. */
    public static function roomFor(int $stored): int
    {
        $floor = require __DIR__ . '/md5.php';
        return max(0, $floor['shelves'] * $floor['parcels_per_shelf'] - $stored);
    }
}
