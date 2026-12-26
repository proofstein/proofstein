/*
 * Link key agreement with the concentrator.
 *
 * The agreement goes through the ECDH module because the concentrator expects
 * its wire format; the derivation after it goes through PSA.
 */

#include "meterseal.h"

#include <mbedtls/ecdh.h>
#include <mbedtls/psa_util.h>

static const uint8_t link_label[] = "meterseal link v2";

int ms_agree_offer(uint8_t *public_key, size_t public_key_size, size_t *public_key_len)
{
	mbedtls_ecdh_context ctx;
	int rc = MS_ERR;

	mbedtls_ecdh_init(&ctx);

	if (mbedtls_ecdh_setup(&ctx, MBEDTLS_ECP_DP_CURVE25519) != 0) /*@PS c2-l1-x25519|ECDH-X25519|1|algorithm|link key agreement with the concentrator */
		goto out;

	if (mbedtls_ecdh_make_public(&ctx, public_key_len, public_key, public_key_size,
	                             mbedtls_psa_get_random, MBEDTLS_PSA_RANDOM_STATE) != 0)
		goto out;

	rc = MS_OK;
out:
	mbedtls_ecdh_free(&ctx);
	return rc;
}

int ms_agree_expand(const uint8_t *shared, size_t shared_len, uint8_t *key, size_t key_len)
{
	psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
	int rc = MS_ERR;

	if (psa_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256)) != PSA_SUCCESS) /*@PS c2-l1-hkdf|HKDF-SHA-256|1|algorithm|link key derivation */
		return MS_ERR;

	if (psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SALT, NULL, 0) != PSA_SUCCESS ||
	    psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_SECRET, shared, shared_len) != PSA_SUCCESS ||
	    psa_key_derivation_input_bytes(&operation, PSA_KEY_DERIVATION_INPUT_INFO, link_label, sizeof(link_label) - 1) != PSA_SUCCESS)
		goto out;

	if (psa_key_derivation_output_bytes(&operation, key, key_len) == PSA_SUCCESS)
		rc = MS_OK;
out:
	psa_key_derivation_abort(&operation);
	return rc;
}
