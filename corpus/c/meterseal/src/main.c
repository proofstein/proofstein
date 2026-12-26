/*
 * meterseal -- run one meter cycle: check the firmware manifest, seal one
 * reading, sign the daily total.
 */

#include "meterseal.h"

#include <stdio.h>
#include <string.h>

#define DEFAULT_CONFIG "etc/meterseal.conf"

static int read_file(const char *path, uint8_t *out, size_t out_size, size_t *out_len)
{
	FILE *file = fopen(path, "rb");

	if (file == NULL)
		return MS_ERR;
	*out_len = fread(out, 1, out_size, file);
	fclose(file);
	return *out_len > 0 ? MS_OK : MS_ERR;
}

/* The bench tool stores signatures as hex so that they survive a serial line. */
static size_t unhex(uint8_t *data, size_t len)
{
	size_t written = 0;
	size_t i;
	unsigned int value;

	for (i = 0; i + 1 < len; i += 2) {
		while (i + 1 < len && (data[i] == '\n' || data[i] == '\r'))
			i++;
		if (i + 1 >= len || sscanf((const char *)data + i, "%2x", &value) != 1)
			break;
		data[written++] = (uint8_t)value;
	}
	return written;
}

int main(int argc, char **argv)
{
	const char *config_path = (argc > 1) ? argv[1] : DEFAULT_CONFIG;
	const char *reading = "e=1042817 p=431 t=2026-03-02T06:15Z";
	struct ms_config config;
	struct ms_identity identity;
	struct ms_frame frame;
	uint8_t manifest[1024];
	uint8_t seal[2 * MS_MAX_SIGNATURE + 128];
	uint8_t shared[32];
	uint8_t key[MS_KEY_BYTES];
	uint8_t offer[64];
	uint8_t digest[MS_DIGEST_BYTES];
	uint8_t tag[16];
	uint8_t signature[PSA_SIGNATURE_MAX_SIZE];
	char total[32];
	size_t manifest_len;
	size_t seal_len;
	size_t offer_len;
	size_t signature_len;
	int rc = 1;

	if (argc > 1 && strcmp(argv[1], "--help") == 0) {
		ms_usage();
		return 0;
	}

	if (ms_config_load(config_path, &config) != MS_OK) {
		fprintf(stderr, "meterseal: cannot read config %s\n", config_path);
		return 1;
	}

	if (psa_crypto_init() != PSA_SUCCESS) {
		fprintf(stderr, "meterseal: crypto core did not start\n");
		return 1;
	}

	if (read_file(config.manifest, manifest, sizeof(manifest), &manifest_len) != MS_OK ||
	    read_file(config.manifest_seal, seal, sizeof(seal) - 1, &seal_len) != MS_OK) {
		fprintf(stderr, "meterseal: cannot read the firmware manifest\n");
		return 1;
	}
	seal[seal_len] = '\0';
	seal_len = unhex(seal, seal_len);

	if (ms_firmware_check(manifest, manifest_len, seal, seal_len) != MS_OK ||
	    ms_image_digest(manifest, manifest_len, digest) != MS_OK) {
		fprintf(stderr, "meterseal: firmware manifest rejected\n");
		return 1;
	}

	if (ms_identity_generate(&identity) != MS_OK) {
		fprintf(stderr, "meterseal: cannot build meter identity\n");
		return 1;
	}

	if (ms_agree_offer(offer, sizeof(offer), &offer_len) != MS_OK ||
	    ms_pairing_secret(shared, sizeof(shared)) != MS_OK ||
	    ms_agree_expand(shared, sizeof(shared), key, sizeof(key)) != MS_OK) {
		fprintf(stderr, "meterseal: link key failed\n");
		goto out;
	}

	if (ms_link_send(config.link, key, (const uint8_t *)reading, strlen(reading),
	                 config.meter_id, &frame) != MS_OK) {
		fprintf(stderr, "meterseal: seal failed for link %s\n", config.link);
		goto out;
	}

	ms_lcd_total(total, sizeof(total), 1042817UL + ms_seed_estimate(3));
	if (ms_identity_sign_total(&identity, (const uint8_t *)total, strlen(total), signature,
	                           sizeof(signature), &signature_len) != MS_OK ||
	    ms_bus_tag(key, (const uint8_t *)total, strlen(total), tag) != MS_OK) {
		fprintf(stderr, "meterseal: daily total not signed\n");
		goto out;
	}

	if (ms_backhaul_configure() != MS_OK) {
		fprintf(stderr, "meterseal: backhaul settings rejected\n");
		goto out;
	}

	printf("cycle done link=%s cipher=%s sealed=%zuB offer=%zuB total=\"%s\" sig=%zuB tag=%02x%02x image=%02x%02x%02x%02x pin=%04u zone=%u\n",
	       config.link, config.frame_cipher, frame.sealed_len, offer_len, total, signature_len,
	       tag[0], tag[1], digest[0], digest[1], digest[2], digest[3], ms_pairing_pin(),
	       ms_tariff_zone(6));
	rc = 0;

out:
	ms_identity_free(&identity);
	mbedtls_psa_crypto_free();
	return rc;
}
