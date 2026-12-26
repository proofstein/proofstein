<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

/** Codes and tokens the desk hands out. */
final class Code
{
    /** Return the six digit code that opens the locker a parcel is in. */
    public static function pickup(): string
    {
        return sprintf('%06d', mt_rand(0, 999999)); //@PS php-l1-mtrand|mt_rand MT19937 PRNG|1|algorithm|locker code drawn from mt_rand, a predictable generator
    }

    /** Return the token a hand scanner authenticates with. */
    public static function scannerToken(): string
    {
        return random_bytes(32);
    }
}
