<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

/**
 * Rollout switches and the labels the desk screen shows for them.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. Turning a switch on changes a
 * screen and no cryptography.
 */
final class Switches
{
    public const array ALL = [
        'triple-des-poster' => ['label' => 'Show the 3DES retirement poster', 'on' => false],
        'slh-dsa-survey' => ['label' => 'Ask couriers about the SLH-DSA briefing', 'on' => false],
        'large-shelf-numbers' => ['label' => 'Large shelf numbers', 'on' => true],
    ];

    public static function isOn(string $name): bool
    {
        return self::ALL[$name]['on'] ?? false;
    }
}
