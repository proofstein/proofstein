/*
 * Operator password.
 *
 * Whoever unlocks a workstation's vault types the operator password. It is
 * stored as a bcrypt hash, the format the web console has used from the start,
 * so that one record works in both places.
 */

#include "deskvault.h"

#include <ow-crypt.h>

#include <string.h>

#define DV_BCRYPT_COST 12

int dv_operator_enrol(const char *password, char *out, int out_size)
{
	unsigned char salt[16];
	char setting[32];

	if (dv_random(salt, sizeof(salt)) != DV_OK)
		return DV_ERR;

	if (crypt_gensalt_rn("$2b$", DV_BCRYPT_COST, (const char *)salt, sizeof(salt), setting, sizeof(setting)) == NULL)
		return DV_ERR;

	return crypt_rn(password, setting, out, out_size) != NULL ? DV_OK : DV_ERR; /*@PS c3-l1-bcrypt|bcrypt|1|algorithm|operator password hash through crypt_blowfish crypt_rn, prefix $2b$ */
}

int dv_operator_check(const char *password, const char *stored)
{
	char candidate[DV_PASSWORD_HASH_BYTES];
	unsigned char difference = 0;
	size_t i;

	if (crypt_rn(password, stored, candidate, sizeof(candidate)) == NULL ||
	    strlen(candidate) != strlen(stored))
		return DV_ERR;

	for (i = 0; candidate[i] != '\0'; i++)
		difference |= (unsigned char)(candidate[i] ^ stored[i]);
	return difference == 0 ? DV_OK : DV_ERR;
}
