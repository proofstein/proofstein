/*
 * Item list geometry.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The second include is this
 * project's own screen layout.
 */

#include "deskvault.h"
#include "sha1.h"
#include "dv_limits.h"

unsigned int dv_rows_on_screen(unsigned int height)
{
	return height > dv_layout_reserved ? (height - dv_layout_reserved) / DV_ROW_HEIGHT : 0;
}
