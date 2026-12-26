/*
 * Help text.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. It prints text and does nothing
 * else.
 */

#include "deskvault.h"

#include <stdio.h>

void dv_usage(void)
{
	puts("usage: deskvault [config]");
	puts("");
	puts("Keeps shared credentials on this workstation. Vault files written by");
	puts("version 1 are RC4 encrypted and have to be opened with version 1.");
}
