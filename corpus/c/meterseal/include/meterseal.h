/*
 * meterseal -- sealing layer of a smart meter's firmware.
 */

#ifndef METERSEAL_H
#define METERSEAL_H

#include <stddef.h>
#include <stdint.h>

#include <psa/crypto.h>

#define MS_OK 0
#define MS_ERR (-1)

#define MS_KEY_BYTES 16
#define MS_NONCE_BYTES 13
#define MS_TAG_BYTES 16
#define MS_MAX_FRAME 256
#define MS_DIGEST_BYTES 32
#define MS_MAX_SIGNATURE 1600

struct ms_frame {
	uint8_t nonce[MS_NONCE_BYTES];
	uint8_t sealed[MS_MAX_FRAME + MS_TAG_BYTES];
	size_t sealed_len;
};

/* Concentrator links, resolved by name from etc/meterseal.conf. */
struct ms_link {
	const char *name;
	int (*seal)(const uint8_t *key, const uint8_t *reading, size_t reading_len,
	            const uint8_t *meter_id, size_t meter_id_len, struct ms_frame *out);
};

/* seal.c */
int ms_seal_frame(const uint8_t *key, const uint8_t *reading, size_t reading_len,
                  const uint8_t *meter_id, size_t meter_id_len, struct ms_frame *out);

/* links.c */
int ms_link_send(const char *name, const uint8_t *key, const uint8_t *reading, size_t reading_len,
                 const char *meter_id, struct ms_frame *out);

/* identity.c */
struct ms_identity {
	psa_key_id_t totals;
	psa_key_id_t commissioning;
};
int ms_identity_generate(struct ms_identity *out);
void ms_identity_free(struct ms_identity *identity);
int ms_identity_sign_total(const struct ms_identity *identity, const uint8_t *total,
                           size_t total_len, uint8_t *signature, size_t signature_size,
                           size_t *signature_len);

/* agree.c */
int ms_agree_offer(uint8_t *public_key, size_t public_key_size, size_t *public_key_len);
int ms_agree_expand(const uint8_t *shared, size_t shared_len, uint8_t *key, size_t key_len);

/* tag.c */
int ms_bus_tag(const uint8_t *key, const uint8_t *message, size_t message_len, uint8_t *tag);

/* firmware.c */
int ms_firmware_check(const uint8_t *manifest, size_t manifest_len, const uint8_t *signature,
                      size_t signature_len);

/* digest.c */
int ms_image_digest(const uint8_t *image, size_t image_len, uint8_t *out);

/* backhaul.c */
int ms_backhaul_configure(void);

/* pairing.c */
unsigned int ms_pairing_pin(void);
int ms_pairing_secret(uint8_t *secret, size_t secret_len);

/* config.c */
struct ms_config {
	char link[64];
	char meter_id[64];
	char frame_cipher[64];
	char manifest[128];
	char manifest_seal[128];
};
int ms_config_load(const char *path, struct ms_config *out);

/* usage.c, port.c, features.c, tariff.c, lcd.c, seed.c */
void ms_usage(void);
int ms_port_spare_flash_kib(void);
int ms_feature_enabled(const char *name);
unsigned int ms_tariff_zone(unsigned int hour);
void ms_lcd_total(char *out, size_t out_len, unsigned long watt_hours);
unsigned long ms_seed_estimate(unsigned int month);

#endif /* METERSEAL_H */
