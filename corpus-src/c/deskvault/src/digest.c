/*
 * Item identifiers.
 *
 * The identifier is behind a local macro because it changed once, between
 * versions 1 and 2, and the rest of this file did not have to.
 */

#include "deskvault.h"

#define DV_ID_PROVIDER BCRYPT_SHA256_ALGORITHM /*@PS +c3-l2-sha256 */

int dv_item_id(const unsigned char *item, size_t item_len, unsigned char *out)
{
	BCRYPT_ALG_HANDLE provider = NULL;
	int rc = DV_ERR;

	if (!dv_cng_ok(BCryptOpenAlgorithmProvider(&provider, DV_ID_PROVIDER, NULL, 0))) /*@PS c3-l2-sha256|SHA-256|2|algorithm|aliased identifier: BCRYPT_SHA256_ALGORITHM reached through the DV_ID_PROVIDER macro */
		return DV_ERR;

	if (dv_cng_ok(BCryptHash(provider, NULL, 0, (PUCHAR)item, (ULONG)item_len, out, DV_ID_BYTES)))
		rc = DV_OK;

	dv_cng_close(provider);
	return rc;
}
