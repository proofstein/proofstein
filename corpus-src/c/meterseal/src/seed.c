/*
 * Seasonal energy estimate data (SEED).
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. SEED is the grid operator's name
 * for its table of monthly estimates; nothing here encrypts anything.
 */

#include "meterseal.h"

/* Watt-hours a household uses on an average day, by month. */
static const unsigned int SEED[12] = {
	11200, 10900, 9800, 8600, 7700, 7100, 7000, 7200, 7900, 9000, 10300, 11000,
};

/* The estimate added while a reading is missing. */
unsigned long ms_seed_estimate(unsigned int month)
{
	return month < 12 ? SEED[month] : 0;
}
