<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

/**
 * Fixed sizes and numbers of the parcel database.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. Every value here is the
 * project's own number; none of them configures cryptography.
 */
final class Limits
{
    /** Width of the legacy_ref column. Release 1 filled it; nothing reads it. */
    public const int SHA1_COLUMN_LENGTH = 40;

    /** Notice shown when a van asks for a slip format this release lacks. */
    public const int ML_DSA_NOTICE_ID = 3044;

    /** Vans the Falcon Street depot sent today. */
    private int $falconVans = 0;

    public function countFalconVan(): int
    {
        return ++$this->falconVans;
    }

    /** Report whether a legacy reference still fits its column. */
    public static function columnFits(string $reference): bool
    {
        return \strlen($reference) <= self::SHA1_COLUMN_LENGTH;
    }
}
