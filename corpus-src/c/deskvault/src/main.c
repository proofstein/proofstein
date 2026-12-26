/*
 * deskvault -- seal one item, sign the item list, prepare the sync session.
 */

#include "deskvault.h"

#include <stdio.h>
#include <string.h>

#define DEFAULT_CONFIG "etc/deskvault.conf"
#define SIGNATURE_MAX 4096

int main(int argc, char **argv)
{
	const char *config_path = (argc > 1) ? argv[1] : DEFAULT_CONFIG;
	const char *item = "printer-admin / rotate-me / building 4";
	struct dv_config config;
	struct dv_identity identity;
	struct dv_item sealed;
	BCRYPT_KEY_HANDLE sync_key = NULL;
	unsigned char key[DV_KEY_BYTES];
	unsigned char id[DV_ID_BYTES];
	unsigned char signature[SIGNATURE_MAX];
	char operator_record[DV_PASSWORD_HASH_BYTES];
	char tray[64];
	ULONG signature_len = 0;
	int rc = 1;

	if (argc > 1 && strcmp(argv[1], "/?") == 0) {
		dv_usage();
		return 0;
	}

	if (dv_config_load(config_path, &config) != DV_OK) {
		fprintf(stderr, "deskvault: cannot read config %s\n", config_path);
		return 1;
	}

	if (dv_identity_generate(&identity) != DV_OK) {
		fprintf(stderr, "deskvault: cannot build workstation identity\n");
		return 1;
	}

	if (dv_random(key, sizeof(key)) != DV_OK ||
	    dv_shelf_put(config.shelf, key, (const unsigned char *)item, strlen(item), &sealed) != DV_OK ||
	    dv_item_id(sealed.sealed, sealed.sealed_len, id) != DV_OK) {
		fprintf(stderr, "deskvault: item not stored on shelf %s\n", config.shelf);
		goto out;
	}

	if (dv_identity_sign_list(&identity, id, sizeof(id), signature, sizeof(signature),
	                          &signature_len) != DV_OK) {
		fprintf(stderr, "deskvault: item list not signed\n");
		goto out;
	}

	if (dv_operator_enrol("correct horse", operator_record, sizeof(operator_record)) != DV_OK ||
	    dv_operator_check("correct horse", operator_record) != DV_OK) {
		fprintf(stderr, "deskvault: operator password not accepted\n");
		goto out;
	}

	if (dv_sync_keypair(&sync_key) != DV_OK || dv_sync_credentials() != DV_OK) {
		fprintf(stderr, "deskvault: sync session with %s not prepared\n", config.sync_server);
		goto out;
	}

	dv_tray_text(tray, sizeof(tray), 1);
	printf("vault ready shelf=%s cipher=%s sealed=%luB sig=%luB id=%02x%02x%02x%02x code=%06u tray=\"%s\"\n",
	       config.shelf, config.item_cipher, sealed.sealed_len, signature_len, id[0], id[1], id[2],
	       id[3], dv_pairing_code(), tray);
	rc = 0;

out:
	dv_cng_drop(sync_key);
	dv_identity_free(&identity);
	SecureZeroMemory(key, sizeof(key));
	return rc;
}
