/*
 * Config reader.
 *
 * The file is a flat `key = value` list; anything after a '#' is a comment.
 */

#include "meterseal.h"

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

static void assign(struct ms_config *out, const char *key, const char *value)
{
	if (strcmp(key, "link") == 0)
		snprintf(out->link, sizeof(out->link), "%s", value);
	else if (strcmp(key, "meter_id") == 0)
		snprintf(out->meter_id, sizeof(out->meter_id), "%s", value);
	else if (strcmp(key, "frame_cipher") == 0)
		snprintf(out->frame_cipher, sizeof(out->frame_cipher), "%s", value);
	else if (strcmp(key, "manifest") == 0)
		snprintf(out->manifest, sizeof(out->manifest), "%s", value);
	else if (strcmp(key, "manifest_seal") == 0)
		snprintf(out->manifest_seal, sizeof(out->manifest_seal), "%s", value);
}

int ms_config_load(const char *path, struct ms_config *out)
{
	FILE *file;
	char line[256];

	if (path == NULL || out == NULL)
		return MS_ERR;

	memset(out, 0, sizeof(*out));

	file = fopen(path, "r");
	if (file == NULL)
		return MS_ERR;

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
	return MS_OK;
}
