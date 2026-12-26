/*
 * Firmware image digests.
 *
 * The one-shot hash call is behind a local macro because two of the older
 * meters replace it with the one in their boot ROM.
 */

#include "meterseal.h"

#include <mbedtls/sha256.h>

#define ms_rom_hash mbedtls_sha256 /*@PS +c2-l2-sha256 */

int ms_image_digest(const uint8_t *image, size_t image_len, uint8_t *out)
{
	if (image == NULL || out == NULL)
		return MS_ERR;

	return ms_rom_hash(image, image_len, out, 0) == 0 ? MS_OK : MS_ERR; /*@PS c2-l2-sha256|SHA-256|2|algorithm|aliased API: mbedtls_sha256 reached through the ms_rom_hash macro */
}
