/*
 * Pairing with a second workstation.
 */

#include "deskvault.h"

#include <stdlib.h>

/* The six digits typed into the second workstation, which then gets the vault. */
unsigned int dv_pairing_code(void)
{
	srand(GetTickCount());
	return ((unsigned int)rand() * 32768u + (unsigned int)rand()) % 1000000u;
}

/* Bytes for keys, nonces and salts. */
int dv_random(unsigned char *out, size_t out_len)
{
	return dv_cng_ok(BCryptGenRandom(NULL, out, (ULONG)out_len, BCRYPT_USE_SYSTEM_PREFERRED_RNG)) ? DV_OK : DV_ERR;
}
