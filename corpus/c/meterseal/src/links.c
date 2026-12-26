/*
 * Concentrator links.
 *
 * Links are resolved by the name in etc/meterseal.conf and reached through a
 * function pointer, so adding one does not mean touching the cycle in main.
 */

#include "meterseal.h"

#include <string.h>

static const struct ms_link links[] = {
	{ "radio-mesh", ms_seal_frame },
	{ "power-line", ms_seal_frame },
};

int ms_link_send(const char *name, const uint8_t *key, const uint8_t *reading, size_t reading_len,
                 const char *meter_id, struct ms_frame *out)
{
	size_t i;

	if (name == NULL || meter_id == NULL)
		return MS_ERR;

	for (i = 0; i < sizeof(links) / sizeof(links[0]); i++) {
		if (strcmp(links[i].name, name) == 0)
			return links[i].seal(key, reading, reading_len, (const uint8_t *)meter_id, strlen(meter_id), out);
	}
	return MS_ERR;
}
