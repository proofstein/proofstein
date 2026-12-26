/*
 * SDK generation, for the About box.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The guard below asks which
 * headers the program was built with by looking for a name only newer ones have.
 */

#include "deskvault.h"

int dv_sdk_generation(void)
{
#ifdef BCRYPT_SHA3_256_ALGORITHM
	return 11;
#else
	return 10;
#endif
}
