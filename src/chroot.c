/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */

/* The chroot keys (spec.md "Chroot options") that need more than a flag: userspec and groups are
 * names resolved in the root's own /etc, like chroot(8) does. */

#include "internal.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ROOT/FILE for the root kinds that have one: the upper of an overlay first, then its layers */
static int root_file(const juno_spec *s, const char *file, char *out, size_t len)
{
	if (s->root_kind == JUNO_ROOT_DIR || s->root_kind == JUNO_ROOT_OVERLAY) {
		if (s->root_path) {
			snprintf(out, len, "%s%s", strcmp(s->root_path, "/") ? s->root_path : "", file);
			if (s->root_kind == JUNO_ROOT_DIR || access(out, F_OK) == 0)
				return 0;
		}
		for (int i = 0; s->root_kind == JUNO_ROOT_OVERLAY && i < s->nlayers; i++) {
			snprintf(out, len, "%s%s", s->layers[i], file);
			if (access(out, F_OK) == 0)
				return 0;
		}
		return 0;
	}
	juno_seterr("userspec and groups need a dir or overlay root");
	return -EINVAL;
}

/* field 3 (the id) of the line whose field 1 is name, or of the line whose id is num (by_num) */
static long lookup(const char *path, const char *name, long num, int by_num, char *found, size_t flen,
	long *field4)
{
	FILE *fp = fopen(path, "re");
	char line[1024];
	long id = -1;

	if (!fp)
		return -1;
	while (fgets(line, sizeof line, fp)) {
		char *c1 = strchr(line, ':'), *c2, *end;
		long v;

		if (!c1 || !(c2 = strchr(c1 + 1, ':')))
			continue;
		v = strtol(c2 + 1, &end, 10);
		if (end == c2 + 1 || v < 0 || v > INT_MAX)	/* malformed: never read as id 0 */
			continue;
		if (by_num ? v != num : ((size_t)(c1 - line) != strlen(name) || strncmp(line, name, c1 - line)))
			continue;
		if (found)
			snprintf(found, flen, "%.*s", (int)(c1 - line), line);
		if (field4 && *end == ':')
			*field4 = strtol(end + 1, NULL, 10);
		id = v;
		break;
	}
	fclose(fp);
	return id;
}

static int resolve(const juno_spec *s, const char *file, const char *name, const char *what, int *out)
{
	char path[4200], *end;
	long id = strtol(name, &end, 10);
	int rc;

	if (!*name) {
		juno_seterr("empty %s", what);
		return -EINVAL;
	}
	if (!*end) {
		if (id < 0 || id > INT_MAX) {
			juno_seterr("%s '%s' is not a valid id", what, name);
			return -EINVAL;
		}
		*out = (int)id;
		return 0;
	}
	if ((rc = root_file(s, file, path, sizeof path)))
		return rc;
	id = lookup(path, name, 0, 0, NULL, 0, NULL);
	if (id < 0) {
		juno_seterr("unknown %s '%s' in %s", what, name, path);
		return -ENOENT;
	}
	*out = (int)id;
	return 0;
}

static int add_group(struct juno_runas *r, int gid)
{
	for (int i = 0; i < r->ngroups; i++) {
		if (r->groups[i] == (unsigned)gid)
			return 0;
	}
	if (r->ngroups == JUNO_MAX_GROUPS) {
		juno_seterr("more than %d groups", JUNO_MAX_GROUPS);
		return -E2BIG;
	}
	r->groups[r->ngroups++] = (unsigned)gid;
	return 0;
}

/* the groups of /etc/group that list name, after own */
static int member_groups(const juno_spec *s, const char *name, int own, struct juno_runas *r)
{
	char path[4200], line[4096];
	FILE *fp;
	int rc = add_group(r, own);

	if (rc || (rc = root_file(s, "/etc/group", path, sizeof path)))
		return rc;
	if (!name[0] || !(fp = fopen(path, "re")))
		return 0;	/* no group file: own gid only */
	while (!rc && fgets(line, sizeof line, fp)) {
		char *c1 = strchr(line, ':'), *c2, *c3, *tok, *save = NULL;
		long g;

		if (!c1 || !(c2 = strchr(c1 + 1, ':')) || !(c3 = strchr(c2 + 1, ':')))
			continue;
		g = strtol(c2 + 1, NULL, 10);
		if (g < 0 || g > INT_MAX)
			continue;
		c3[strcspn(c3, "\r\n")] = 0;
		for (tok = strtok_r(c3 + 1, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
			if (!strcmp(tok, name)) {
				rc = add_group(r, (int)g);
				break;
			}
		}
	}
	fclose(fp);
	return rc;
}

int juno_resolve_runas(const juno_spec *s, struct juno_runas *r)
{
	char spec[sizeof s->userspec], *colon = NULL, *tok, *save = NULL;
	char list[sizeof s->groups];
	int rc;

	memset(r, 0, sizeof *r);
	if (!s->userspec[0] && !s->groups[0])
		return 0;
	r->set = true;
	if (s->userspec[0]) {
		memcpy(spec, s->userspec, sizeof spec);
		colon = strchr(spec, ':');
		if (colon)
			*colon = 0;
		if (spec[0] && (rc = resolve(s, "/etc/passwd", spec, "user", &r->uid)))
			return rc;
		if (colon && colon[1] && (rc = resolve(s, "/etc/group", colon + 1, "group", &r->gid)))
			return rc;
	}
	if (s->groups[0]) {
		memcpy(list, s->groups, sizeof list);
		r->groups_set = true;
		for (tok = strtok_r(list, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
			int g;

			if ((rc = resolve(s, "/etc/group", tok, "group", &g)) || (rc = add_group(r, g)))
				return rc;
		}
	} else if (s->userspec[0] && s->idmap_full) {
		/* only a full map can set groups: a single-id map has setgroups disabled */
		char path[4200], name[256] = "";
		long pgid = -1;
		int has_group = colon && colon[1];

		if ((rc = root_file(s, "/etc/passwd", path, sizeof path)))
			return rc;
		lookup(path, NULL, r->uid, 1, name, sizeof name, &pgid);
		r->groups_set = true;
		rc = member_groups(s, name, has_group ? r->gid : pgid >= 0 && pgid <= INT_MAX ? (int)pgid : 0, r);
		if (rc)
			return rc;
	}
	return 0;
}

int juno_chroot_opts_ns_only(const juno_spec *s)
{
	static const char *const keys[] = { "mount", "userspec", "groups", "host-ns", "proc", "sys", "dev",
		"pristine-root", "ctty", "seccomp = denylist", "seccomp = abi" };
	bool set[] = { s->mount_ok, s->userspec[0], s->groups[0], s->host_ipc || s->host_uts, s->proc_mode,
		s->sys_mode, s->dev_mode, s->pristine_root, s->ctty_keep, s->seccomp == JUNO_SECCOMP_DENYLIST,
		s->seccomp == JUNO_SECCOMP_ABI };

	if (!strcmp(s->backend, "ns"))
		return 0;
	for (size_t i = 0; i < sizeof keys / sizeof *keys; i++) {
		if (set[i]) {
			juno_seterr("%s is ns-only", keys[i]);
			return -EINVAL;
		}
	}
	return 0;
}
