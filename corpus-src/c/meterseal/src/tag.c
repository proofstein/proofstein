/*
 * Tags for the wired bus.
 *
 * Wired M-Bus frames are readable by anyone in the cellar and only need to be
 * unforgeable, so they carry a tag and no encryption.
 */

#include "meterseal.h"

#include <mbedtls/cipher.h>
#include <mbedtls/cmac.h>

int ms_bus_tag(const uint8_t *key, const uint8_t *message, size_t message_len, uint8_t *tag)
{
	const mbedtls_cipher_info_t *info = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB); /*@PS c2-l1-cmac|AES-128-CMAC|1|algorithm|wired bus frame tag through mbedtls_cipher_cmac */

	if (info == NULL)
		return MS_ERR;

	if (mbedtls_cipher_cmac(info, key, MS_KEY_BYTES * 8, message, message_len, tag) != 0)
		return MS_ERR;
	return MS_OK;
}
