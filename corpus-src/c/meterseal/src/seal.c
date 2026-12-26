/*
 * Reading frame sealing.
 *
 * CCM rather than GCM: the radio module has a CCM engine, and a frame is one
 * short packet whose length is known before it is sealed.
 */

#include "meterseal.h"

int ms_seal_frame(const uint8_t *key, const uint8_t *reading, size_t reading_len,
                  const uint8_t *meter_id, size_t meter_id_len, struct ms_frame *out)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t id = PSA_KEY_ID_NULL;
	int rc = MS_ERR;

	if (key == NULL || reading == NULL || out == NULL || reading_len > MS_MAX_FRAME)
		return MS_ERR;

	if (psa_generate_random(out->nonce, sizeof(out->nonce)) != PSA_SUCCESS)
		return MS_ERR;

	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
	psa_set_key_algorithm(&attributes, PSA_ALG_CCM);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);

	if (psa_import_key(&attributes, key, MS_KEY_BYTES, &id) != PSA_SUCCESS)
		return MS_ERR;

	if (psa_aead_encrypt(id, PSA_ALG_CCM, out->nonce, sizeof(out->nonce), meter_id, meter_id_len, /*@PS c2-l1-aesccm|AES-128-CCM|1|algorithm|reading frame AEAD through PSA psa_aead_encrypt */
	                     reading, reading_len, out->sealed, sizeof(out->sealed),
	                     &out->sealed_len) == PSA_SUCCESS)
		rc = MS_OK;

	psa_destroy_key(id);
	return rc;
}
