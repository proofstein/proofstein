/*
 * Workstation identity.
 *
 * The item list is kept for as long as the department exists, so it is signed
 * with ML-DSA. The P-256 key identifies the workstation to the sync server, and
 * the RSA key wraps the recovery copy and lives in the system key store.
 */

#include "deskvault.h"
#include "dv_pqc.h"

#include <ncrypt.h>

static int list_key(BCRYPT_KEY_HANDLE *out)
{
	BCRYPT_ALG_HANDLE provider = NULL;
	int rc = DV_ERR;

	if (!dv_cng_ok(BCryptOpenAlgorithmProvider(&provider, BCRYPT_MLDSA_ALGORITHM, NULL, 0))) /*@PS c3-l1-mldsa|ML-DSA-65|1|algorithm|item list signing key through CNG, algorithm identifier L"ML-DSA" */
		return DV_ERR;

	if (dv_cng_ok(BCryptGenerateKeyPair(provider, out, 0, 0)) &&
	    dv_cng_ok(BCryptSetProperty(*out, BCRYPT_PARAMETER_SET_NAME, (PUCHAR)BCRYPT_MLDSA_PARAMETER_SET_65, sizeof(BCRYPT_MLDSA_PARAMETER_SET_65), 0)) &&
	    dv_cng_ok(BCryptFinalizeKeyPair(*out, 0)))
		rc = DV_OK;

	dv_cng_close(provider);
	return rc;
}

static int workstation_key(BCRYPT_KEY_HANDLE *out)
{
	BCRYPT_ALG_HANDLE provider = NULL;
	int rc = DV_ERR;

	if (!dv_cng_ok(BCryptOpenAlgorithmProvider(&provider, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0))) /*@PS c3-l1-ecdsa|ECDSA-P256|1|algorithm|workstation key for the sync server */
		return DV_ERR;

	if (dv_cng_ok(BCryptGenerateKeyPair(provider, out, 256, 0)) &&
	    dv_cng_ok(BCryptFinalizeKeyPair(*out, 0)))
		rc = DV_OK;

	dv_cng_close(provider);
	return rc;
}

int dv_identity_generate(struct dv_identity *out)
{
	out->list_signing = NULL;
	out->workstation = NULL;

	if (list_key(&out->list_signing) != DV_OK || workstation_key(&out->workstation) != DV_OK) {
		dv_identity_free(out);
		return DV_ERR;
	}
	return DV_OK;
}

void dv_identity_free(struct dv_identity *identity)
{
	dv_cng_drop(identity->list_signing);
	dv_cng_drop(identity->workstation);
}

int dv_identity_sign_list(const struct dv_identity *identity, const unsigned char *list,
                          size_t list_len, unsigned char *signature, ULONG signature_size,
                          ULONG *signature_len)
{
	/* The pure variant signs the list itself; there is no separate digest. */
	if (!dv_cng_ok(BCryptSignHash(identity->list_signing, NULL, (PUCHAR)list, (ULONG)list_len,
	                              signature, signature_size, signature_len, 0)))
		return DV_ERR;
	return DV_OK;
}

/* Creates the recovery key in the user's key store, once per workstation. */
int dv_identity_recovery_key(const wchar_t *container)
{
	NCRYPT_PROV_HANDLE store = 0;
	NCRYPT_KEY_HANDLE key = 0;
	DWORD bits = 3072;
	int rc = DV_ERR;

	if (NCryptOpenStorageProvider(&store, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS)
		return DV_ERR;

	if (NCryptCreatePersistedKey(store, &key, NCRYPT_RSA_ALGORITHM, container, 0, 0) != ERROR_SUCCESS) /*@PS c3-l1-rsa|RSA-3072|1|algorithm|recovery key in the CNG key store */
		goto out;

	if (NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, (PBYTE)&bits, sizeof(bits), 0) == ERROR_SUCCESS &&
	    NCryptFinalizeKey(key, 0) == ERROR_SUCCESS)
		rc = DV_OK;

	NCryptFreeObject(key);
out:
	NCryptFreeObject(store);
	return rc;
}
