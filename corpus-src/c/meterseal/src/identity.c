/*
 * Meter identity.
 *
 * The P-256 key signs the daily total. The RSA key is there for the handheld
 * commissioning tool, which predates the meter by ten years.
 */

#include "meterseal.h"

static psa_status_t generate(psa_key_type_t type, size_t bits, psa_algorithm_t algorithm,
                             psa_key_id_t *out)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
	psa_set_key_algorithm(&attributes, algorithm);
	psa_set_key_type(&attributes, type);
	psa_set_key_bits(&attributes, bits);
	return psa_generate_key(&attributes, out);
}

int ms_identity_generate(struct ms_identity *out)
{
	out->totals = PSA_KEY_ID_NULL;
	out->commissioning = PSA_KEY_ID_NULL;

	if (generate(PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1), 256, PSA_ALG_ECDSA(PSA_ALG_SHA_256), &out->totals) != PSA_SUCCESS) /*@PS c2-l1-ecdsa|ECDSA-P256|1|algorithm|daily total signing key */
		return MS_ERR;

	if (generate(PSA_KEY_TYPE_RSA_KEY_PAIR, 2048, PSA_ALG_RSA_PSS(PSA_ALG_SHA_256), &out->commissioning) != PSA_SUCCESS) { /*@PS c2-l1-rsa|RSA-2048|1|algorithm|commissioning tool key */
		ms_identity_free(out);
		return MS_ERR;
	}
	return MS_OK;
}

void ms_identity_free(struct ms_identity *identity)
{
	psa_destroy_key(identity->totals);
	psa_destroy_key(identity->commissioning);
}

int ms_identity_sign_total(const struct ms_identity *identity, const uint8_t *total,
                           size_t total_len, uint8_t *signature, size_t signature_size,
                           size_t *signature_len)
{
	if (psa_sign_message(identity->totals, PSA_ALG_ECDSA(PSA_ALG_SHA_256), total, total_len,
	                     signature, signature_size, signature_len) != PSA_SUCCESS)
		return MS_ERR;
	return MS_OK;
}
