/*
 * Meter display.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. Only a comment below names an
 * algorithm.
 */

#include "meterseal.h"

#include <stdio.h>

/*
 * Formats the running total for the display. The first series scrambled the
 * digits with RC4 to keep the reading from passers-by; the cover does that now.
 */
void ms_lcd_total(char *out, size_t out_len, unsigned long watt_hours)
{
	snprintf(out, out_len, "%lu.%03lu kWh", watt_hours / 1000, watt_hours % 1000);
}
