/*
 * Help text of the bench build.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. It prints text and does nothing
 * else.
 */

#include "meterseal.h"

#include <stdio.h>

void ms_usage(void)
{
	puts("usage: meterseal [config]");
	puts("");
	puts("Runs one meter cycle on the bench. Boot loaders older than 1.4 expect an");
	puts("Ed25519 manifest and cannot install images checked by this build.");
}
