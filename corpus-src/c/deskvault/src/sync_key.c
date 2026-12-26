/*
 * Key agreement with the sync server.
 *
 * The sync session carries every credential the department has, so it is agreed
 * with ML-KEM. The workstation holds the decapsulation half.
 */

#include "deskvault.h"
#include "dv_pqc.h"

int dv_sync_keypair(BCRYPT_KEY_HANDLE *out)
{
	BCRYPT_ALG_HANDLE provider = NULL;
	BCRYPT_KEY_HANDLE pair = NULL;
	int rc = DV_ERR;

	if (!dv_cng_ok(BCryptOpenAlgorithmProvider(&provider, BCRYPT_MLKEM_ALGORITHM, NULL, 0))) /*@PS c3-l1-mlkem|ML-KEM-768|1|algorithm|sync server key agreement through CNG, algorithm identifier L"ML-KEM" */
		return DV_ERR;

	/* The length is zero: the parameter set decides it, and has to be named
	 * before the pair is finalized. */
	if (dv_cng_ok(BCryptGenerateKeyPair(provider, &pair, 0, 0)) &&
	    dv_cng_ok(BCryptSetProperty(pair, BCRYPT_PARAMETER_SET_NAME, (PUCHAR)BCRYPT_MLKEM_PARAMETER_SET_768, sizeof(BCRYPT_MLKEM_PARAMETER_SET_768), 0)) &&
	    dv_cng_ok(BCryptFinalizeKeyPair(pair, 0))) {
		*out = pair;
		rc = DV_OK;
	} else {
		dv_cng_drop(pair);
	}

	dv_cng_close(provider);
	return rc;
}
