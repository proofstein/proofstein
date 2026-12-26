/*
 * Export files for the 2012 version.
 *
 * Two branch offices still run it, and it reads only what CryptoAPI writes. The
 * caller acquires the PROV_RSA_AES provider and releases it.
 */

#include "deskvault.h"

int dv_export_key(HCRYPTPROV provider, HCRYPTKEY *out)
{
	DWORD mode = CRYPT_MODE_CBC;

	if (!CryptGenKey(provider, CALG_AES_256, CRYPT_EXPORTABLE, out)) /*@PS c3-l1-capi-aes|AES-256-CBC|1|algorithm|export file key through CryptoAPI CryptGenKey */
		return DV_ERR;

	if (!CryptSetKeyParam(*out, KP_MODE, (const BYTE *)&mode, 0)) {
		CryptDestroyKey(*out);
		return DV_ERR;
	}
	return DV_OK;
}

int dv_export_checksum(HCRYPTPROV provider, const unsigned char *file, DWORD file_len,
                       unsigned char *out, DWORD *out_len)
{
	HCRYPTHASH hash = 0;
	int rc = DV_ERR;

	if (!CryptCreateHash(provider, CALG_SHA_512, 0, 0, &hash)) /*@PS c3-l1-capi-sha512|SHA-512|1|algorithm|export file checksum through CryptoAPI CryptCreateHash */
		return DV_ERR;

	if (CryptHashData(hash, file, file_len, 0) && CryptGetHashParam(hash, HP_HASHVAL, out, out_len, 0))
		rc = DV_OK;

	CryptDestroyHash(hash);
	return rc;
}
