/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "internal.h"
#include <stdio.h>
#include <string.h>

/* AppArmor is optional everywhere: report what the host has, never fail because it is absent.
 * The profile list needs securityfs, so it may be readable while the module parameter is not,
 * and the other way round; each line says what its own file said, "unknown" when unreadable. */
void juno_apparmor_report(char *buf, size_t len)
{
	char line[256], cell[16] = "unknown";
	const char *enabled = "no";
	size_t used;
	FILE *fp;

	fp = fopen("/sys/module/apparmor/parameters/enabled", "re");
	if (fp) {
		if (fgets(line, sizeof line, fp) && line[0] == 'Y')
			enabled = "yes";
		fclose(fp);
	}
	fp = fopen("/sys/kernel/security/apparmor/profiles", "re");
	if (fp) {
		snprintf(cell, sizeof cell, "not loaded");
		while (fgets(line, sizeof line, fp)) {
			if (!strncmp(line, "juno-cell (", 11)) {
				snprintf(cell, sizeof cell, "loaded");
				break;
			}
		}
		fclose(fp);
	}
	used = strlen(buf);
	if (used < len)
		snprintf(buf + used, len - used, "apparmor: %s\napparmor juno-cell: %s\n", enabled, cell);
}

int juno_probe(const char *backend_name, char *report, size_t len)
{
	const char *name = backend_name ? backend_name : "ns";
	const struct juno_backend *backend = juno_backend_find(name);
	int rc = juno_backend_need(backend, name);

	if (rc)
		return rc;
	if (len)
		report[0] = 0;
	rc = backend->probe(report, len);
	juno_apparmor_report(report, len);
	return rc;
}
