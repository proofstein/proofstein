/*
 * Flash budget of the board.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The guard below names a library
 * option; the code under it returns a number.
 */

#include "meterseal.h"

#include <mbedtls/build_info.h>

/* What the crypto library costs is known per option; the board has 96 KiB. */
int ms_port_spare_flash_kib(void)
{
#if defined(MBEDTLS_DES_C)
	return 96 - 71;
#else
	return 96 - 66;
#endif
}
