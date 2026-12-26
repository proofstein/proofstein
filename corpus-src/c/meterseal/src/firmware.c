/*
 * Firmware manifest verification.
 *
 * The meter only ever verifies. The signing side keeps the one-time key index
 * and runs on the release station, never on a meter.
 */

#include "meterseal.h"
#include "ms_release_key.h"

#include <mbedtls/lms.h>

int ms_firmware_check(const uint8_t *manifest, size_t manifest_len, const uint8_t *signature,
                      size_t signature_len)
{
	mbedtls_lms_public_t key;
	int rc = MS_ERR;

	mbedtls_lms_public_init(&key);

	if (mbedtls_lms_import_public_key(&key, ms_release_key, sizeof(ms_release_key)) != 0)
		goto out;

	if (mbedtls_lms_verify(&key, manifest, manifest_len, signature, signature_len) != 0) /*@PS c2-l1-lms|LMS|1|algorithm|firmware manifest signature, LMS_SHA256_M32_H10 through mbedtls_lms_verify */
		goto out;

	rc = MS_OK;
out:
	mbedtls_lms_public_free(&key);
	return rc;
}
