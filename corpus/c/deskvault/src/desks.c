/*
 * Desk equipment status (DES).
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. DES is what the facilities team
 * calls its desk table; nothing here encrypts anything.
 */

#include "deskvault.h"

enum des_state { DES_FREE, DES_BOOKED, DES_REPAIR };

static const enum des_state DES[] = { DES_FREE, DES_BOOKED, DES_BOOKED, DES_REPAIR };

const char *dv_desk_state(unsigned int desk)
{
	if (desk >= sizeof(DES) / sizeof(DES[0]))
		return "unknown";
	switch (DES[desk]) {
	case DES_FREE:
		return "free";
	case DES_BOOKED:
		return "booked";
	default:
		return "in repair";
	}
}
