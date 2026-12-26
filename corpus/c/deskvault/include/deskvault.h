/*
 * deskvault -- shared credentials on Windows workstations.
 */

#ifndef DESKVAULT_H
#define DESKVAULT_H

#include <windows.h>
#include <bcrypt.h>

#include <stddef.h>

#define DV_OK 0
#define DV_ERR (-1)

#define DV_KEY_BYTES 32
#define DV_NONCE_BYTES 12
#define DV_TAG_BYTES 16
#define DV_MAX_ITEM 4096
#define DV_ID_BYTES 32
#define DV_PASSWORD_HASH_BYTES 64

struct dv_item {
	unsigned char nonce[DV_NONCE_BYTES];
	unsigned char tag[DV_TAG_BYTES];
	unsigned char sealed[DV_MAX_ITEM];
	ULONG sealed_len;
};

/* Item shelves, resolved by name from etc/deskvault.conf. */
struct dv_shelf {
	const char *name;
	int (*seal)(const unsigned char *key, const unsigned char *plain, size_t plain_len,
	            struct dv_item *out);
};

/* seal.c */
int dv_seal_item(const unsigned char *key, const unsigned char *plain, size_t plain_len,
                 struct dv_item *out);

/* shelves.c */
int dv_shelf_put(const char *shelf, const unsigned char *key, const unsigned char *plain,
                 size_t plain_len, struct dv_item *out);

/* identity.c */
struct dv_identity {
	BCRYPT_KEY_HANDLE list_signing;
	BCRYPT_KEY_HANDLE workstation;
};
int dv_identity_generate(struct dv_identity *out);
void dv_identity_free(struct dv_identity *identity);
int dv_identity_sign_list(const struct dv_identity *identity, const unsigned char *list,
                          size_t list_len, unsigned char *signature, ULONG signature_size,
                          ULONG *signature_len);
int dv_identity_recovery_key(const wchar_t *container);

/* sync_key.c */
int dv_sync_keypair(BCRYPT_KEY_HANDLE *out);

/* digest.c */
int dv_item_id(const unsigned char *item, size_t item_len, unsigned char *out);

/* legacy_export.c */
int dv_export_key(HCRYPTPROV provider, HCRYPTKEY *out);
int dv_export_checksum(HCRYPTPROV provider, const unsigned char *file, DWORD file_len,
                       unsigned char *out, DWORD *out_len);

/* sync_channel.c */
int dv_sync_credentials(void);

/* operator_password.c */
int dv_operator_enrol(const char *password, char *out, int out_size);
int dv_operator_check(const char *password, const char *stored);

/* pairing.c */
unsigned int dv_pairing_code(void);
int dv_random(unsigned char *out, size_t out_len);

/* cng_status.c */
int dv_cng_ok(NTSTATUS status);
void dv_cng_close(BCRYPT_ALG_HANDLE provider);
void dv_cng_drop(BCRYPT_KEY_HANDLE key);

/* config.c */
struct dv_config {
	char shelf[64];
	char sync_server[128];
	char item_cipher[64];
};
int dv_config_load(const char *path, struct dv_config *out);

/* usage.c, sdk.c, features.c, rows.c, tray.c, desks.c */
void dv_usage(void);
int dv_sdk_generation(void);
int dv_feature_enabled(const char *name);
unsigned int dv_rows_on_screen(unsigned int height);
void dv_tray_text(char *out, size_t out_len, unsigned int items);
const char *dv_desk_state(unsigned int desk);

#endif /* DESKVAULT_H */
