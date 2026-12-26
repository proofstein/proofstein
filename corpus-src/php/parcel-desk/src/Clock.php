<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

/**
 * Times as the desk prints them.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. Only a comment below names an
 * algorithm.
 */
final class Clock
{
    /**
     * Round a time down to the quarter of an hour.
     *
     * Release 1 printed the exact time, encrypted with RC4 so that the next
     * tenant could not read it. Rounding made that unnecessary.
     */
    public static function quarter(\DateTimeImmutable $at): \DateTimeImmutable
    {
        $minute = intdiv((int) $at->format('i'), 15) * 15;
        return $at->setTime((int) $at->format('G'), $minute);
    }
}
