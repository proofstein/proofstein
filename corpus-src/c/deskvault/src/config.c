/*
 * Config reader.
 *
 * The file is a flat `key = value` list; anything after a '#' is a comment.
 */

#include "deskvault.h"

#include <stdio.h>
#include <string.h>

static char *trim(char *s)
{
	char *end;

	while (*s == ' ' || *s == '\t')
		s++;
	if (*s == '\0')
		return s;

	end = s + strlen(s) - 1;
	while (end > s && (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r' ||
	                   *end == '"' || *end == '\''))
		*end-- = '\0';

	if (*s == '"' || *s == '\'')
		s++;
	return s;
}

static void assign(struct dv_config *out, const char *key, const char *value)
{
	if (strcmp(key, "shelf") == 0)
		snprintf(out->shelf, sizeof(out->shelf), "%s", value);
	else if (strcmp(key, "sync_server") == 0)
		snprintf(out->sync_server, sizeof(out->sync_server), "%s", value);
	else if (strcmp(key, "item_cipher") == 0)
		snprintf(out->item_cipher, sizeof(out->item_cipher), "%s", value);
}

int dv_config_load(const char *path, struct dv_config *out)
{
	FILE *file;
	char line[256];

	if (path == NULL || out == NULL)
		return DV_ERR;

	memset(out, 0, sizeof(*out));

	file = fopen(path, "r");
	if (file == NULL)
		return DV_ERR;

	while (fgets(line, sizeof(line), file) != NULL) {
		char *comment = strchr(line, '#');
		char *separator;
		char *key;
		char *value;

		if (comment != NULL)
			*comment = '\0';

		separator = strchr(line, '=');
		if (separator == NULL)
			continue;

		*separator = '\0';
		key = trim(line);
		value = trim(separator + 1);

		if (*key != '\0' && *value != '\0')
			assign(out, key, value);
	}

	fclose(file);
	return DV_OK;
}
