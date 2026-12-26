/*
 * Display pairing.
 *
 * An in-home display shows up on the radio, asks for the PIN on the meter's
 * screen, and is given a secret of its own once the PIN matches.
 */

#include "meterseal.h"

#include <stdlib.h>
#include <time.h>

/* The four digits shown on the meter while a display is pairing. */
unsigned int ms_pairing_pin(void)
{
	srand((unsigned int)time(NULL));
	return (unsigned int)rand() % 10000;
}

/* The secret a paired display keeps. */
int ms_pairing_secret(uint8_t *secret, size_t secret_len)
{
	return psa_generate_random(secret, secret_len) == PSA_SUCCESS ? MS_OK : MS_ERR;
}
