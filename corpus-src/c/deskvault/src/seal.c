/*
 * Item sealing.
 */

#include "deskvault.h"

int dv_seal_item(const unsigned char *key, const unsigned char *plain, size_t plain_len,
                 struct dv_item *out)
{
	BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO mode;
	BCRYPT_ALG_HANDLE provider = NULL;
	BCRYPT_KEY_HANDLE handle = NULL;
	int rc = DV_ERR;

	if (key == NULL || plain == NULL || out == NULL || plain_len > sizeof(out->sealed))
		return DV_ERR;

	if (dv_random(out->nonce, sizeof(out->nonce)) != DV_OK)
		return DV_ERR;

	if (!dv_cng_ok(BCryptOpenAlgorithmProvider(&provider, BCRYPT_AES_ALGORITHM, NULL, 0))) /*@PS c3-l1-aesgcm|AES-256-GCM|1|algorithm|item AEAD through CNG: BCRYPT_AES_ALGORITHM in GCM chaining mode */
		return DV_ERR;

	if (!dv_cng_ok(BCryptSetProperty(provider, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
	                                 sizeof(BCRYPT_CHAIN_MODE_GCM), 0)))
		goto out;

	if (!dv_cng_ok(BCryptGenerateSymmetricKey(provider, &handle, NULL, 0, (PUCHAR)key,
	                                          DV_KEY_BYTES, 0)))
		goto out;

	BCRYPT_INIT_AUTH_MODE_INFO(mode);
	mode.pbNonce = out->nonce;
	mode.cbNonce = sizeof(out->nonce);
	mode.pbTag = out->tag;
	mode.cbTag = sizeof(out->tag);

	if (dv_cng_ok(BCryptEncrypt(handle, (PUCHAR)plain, (ULONG)plain_len, &mode, NULL, 0,
	                            out->sealed, sizeof(out->sealed), &out->sealed_len, 0)))
		rc = DV_OK;
out:
	dv_cng_drop(handle);
	dv_cng_close(provider);
	return rc;
}
