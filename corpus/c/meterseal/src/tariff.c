/*
 * Tariff zones.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The second include is this
 * project's own meter data layout.
 */

#include "meterseal.h"
#include "md5.h"
#include "ms_limits.h"

/* Zone 1 is the day rate, zone 2 the night rate. */
unsigned int ms_tariff_zone(unsigned int hour)
{
	return (hour >= ms_day.peak_from && hour < ms_day.peak_until) ? 1 : 2;
}
