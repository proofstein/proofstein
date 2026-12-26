/*
 * CNG handle and status helpers.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. BCrypt is the prefix of the
 * Windows interface; the calls below test a status and release a handle, and
 * have nothing to do with the password hash next door.
 */

#include "deskvault.h"

int dv_cng_ok(NTSTATUS status)
{
	return BCRYPT_SUCCESS(status);
}

void dv_cng_close(BCRYPT_ALG_HANDLE provider)
{
	if (provider != NULL)
		BCryptCloseAlgorithmProvider(provider, 0);
}

void dv_cng_drop(BCRYPT_KEY_HANDLE key)
{
	if (key != NULL)
		BCryptDestroyKey(key);
}
