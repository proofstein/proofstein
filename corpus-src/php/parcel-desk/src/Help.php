<?php

declare(strict_types=1);

namespace Proofstein\ParcelDesk;

/**
 * Help text.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. It prints help and does nothing
 * else.
 */
final class Help
{
    public static function text(): string
    {
        return <<<'TEXT'
            usage: parcel-desk [--config=path]

            Files parcels, signs handover slips and passes manifests to couriers.

            Locker PINs exported from parcel-desk 1.x were hashed with scrypt and
            cannot be imported. Tenants with such a PIN choose a new one.

            TEXT;
    }
}
