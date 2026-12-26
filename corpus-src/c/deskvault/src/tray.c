/*
 * Notification area text.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. Only a comment below names an
 * algorithm.
 */

#include "deskvault.h"

#include <stdio.h>

/*
 * The text shown when the pointer rests on the icon. Version 1 added "3DES" in
 * brackets, which the auditors asked about every year until it was dropped.
 */
void dv_tray_text(char *out, size_t out_len, unsigned int items)
{
	snprintf(out, out_len, "%u item%s, locked", items, items == 1 ? "" : "s");
}
