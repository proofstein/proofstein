<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

/**
 * What an older installation still needs.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The guard below names a cipher;
 * the branch it guards sets a label width.
 */
final class Compat
{
    /** Characters on one line of a shelf label. */
    public static function labelWidth(): int
    {
        if (\defined('PARCEL_DESK_BLOWFISH_LABELS')) {
            return 24;
        }
        return 32;
    }
}
