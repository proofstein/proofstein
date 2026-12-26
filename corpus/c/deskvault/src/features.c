/*
 * Switches of the settings dialog.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The names are labels for the
 * dialog; turning one on changes no cryptography.
 */

#include "deskvault.h"

#include <string.h>

struct dv_feature {
	const char *name;
	const char *label;
	int enabled;
};

static const struct dv_feature features[] = {
	{ "ed25519-icon", "Show an icon beside notes that contain an Ed25519 key", 1 },
	{ "xmss-banner", "Hide the banner about the XMSS webinar", 0 },
	{ "compact-rows", "Compact rows", 0 },
};

int dv_feature_enabled(const char *name)
{
	size_t i;

	for (i = 0; i < sizeof(features) / sizeof(features[0]); i++) {
		if (strcmp(features[i].name, name) == 0)
			return features[i].enabled;
	}
	return 0;
}
