/*
 * Switches the head-end can turn on over the air.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. The names are labels for the
 * operator's screen; turning one on changes no cryptography.
 */

#include "meterseal.h"

#include <string.h>

struct ms_feature {
	const char *name;
	const char *label;
	int enabled;
};

static const struct ms_feature features[] = {
	{ "ml-dsa-notice", "Show the notice about the ML-DSA field trial", 1 },
	{ "hide-camellia-hint", "Hide the Camellia hint in the installer menu", 0 },
	{ "large-digits", "Large digits on the display", 0 },
};

int ms_feature_enabled(const char *name)
{
	size_t i;

	for (i = 0; i < sizeof(features) / sizeof(features[0]); i++) {
		if (strcmp(features[i].name, name) == 0)
			return features[i].enabled;
	}
	return 0;
}
