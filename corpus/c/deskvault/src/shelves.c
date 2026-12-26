/*
 * Item shelves.
 *
 * Shelves are resolved by the name in etc/deskvault.conf and reached through a
 * function pointer, so adding one does not mean touching main.
 */

#include "deskvault.h"

#include <string.h>

static const struct dv_shelf shelves[] = {
	{ "local-profile", dv_seal_item },
	{ "roaming-profile", dv_seal_item },
};

int dv_shelf_put(const char *shelf, const unsigned char *key, const unsigned char *plain,
                 size_t plain_len, struct dv_item *out)
{
	size_t i;

	if (shelf == NULL)
		return DV_ERR;

	for (i = 0; i < sizeof(shelves) / sizeof(shelves[0]); i++) {
		if (strcmp(shelves[i].name, shelf) == 0)
			return shelves[i].seal(key, plain, plain_len, out);
	}
	return DV_ERR;
}
