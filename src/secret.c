/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "internal.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Host-side secret lookup. A source is "SCHEME:ARG"; each scheme is one row of the table below,
 * so another backend (a keyring, say) is one more row. Values are only ever read by the egress
 * proxy, when it opens an upstream connection. */

struct secret_backend {
	const char *scheme;
	int (*check)(const char *arg, const char *name);
	int (*read)(const char *arg, const char *name, char *out, size_t cap);
};

static int file_open(const char *dir, const char *name, int *fd)
{
	char path[4096];
	struct stat st;

	if (snprintf(path, sizeof path, "%s/%s", dir, name) >= (int)sizeof path)
		return -ENAMETOOLONG;
	*fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NOCTTY);
	if (*fd < 0)
		return -errno;
	if (fstat(*fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077)) {
		close(*fd);
		juno_seterr("secret %s: the file must be a regular file owned by you with mode 0600", name);
		return -EACCES;
	}
	return 0;
}

static int file_check(const char *dir, const char *name)
{
	int fd, rc = file_open(dir, name, &fd);

	if (!rc)
		close(fd);
	return rc;
}

static int file_read(const char *dir, const char *name, char *out, size_t cap)
{
	int fd, rc = file_open(dir, name, &fd);
	ssize_t got;

	if (rc)
		return rc;
	got = read(fd, out, cap - 1);
	close(fd);
	if (got < 0)
		return -errno;
	if ((size_t)got >= cap - 1)
		return -E2BIG;
	out[got] = 0;
	return (int)got;
}

static int env_name(const char *prefix, const char *name, char *var, size_t cap)
{
	if (snprintf(var, cap, "%s%s", prefix, name) >= (int)cap)
		return -ENAMETOOLONG;
	return 0;
}

static int env_check(const char *prefix, const char *name)
{
	char var[256];
	int rc = env_name(prefix, name, var, sizeof var);

	if (rc)
		return rc;
	if (!getenv(var)) {
		juno_seterr("secret %s: environment variable %s is not set", name, var);
		return -ENOENT;
	}
	return 0;
}

static int env_read(const char *prefix, const char *name, char *out, size_t cap)
{
	char var[256];
	const char *value;
	int rc = env_name(prefix, name, var, sizeof var);

	if (rc)
		return rc;
	value = getenv(var);
	if (!value)
		return -ENOENT;
	if (strlen(value) >= cap)
		return -E2BIG;
	strcpy(out, value);
	return (int)strlen(out);
}

static const struct secret_backend backends[] = {
	{ "file", file_check, file_read },
	{ "env", env_check, env_read },
};

static const struct secret_backend *find(const char *source, const char **arg)
{
	const char *colon = source ? strchr(source, ':') : NULL;

	if (!colon || !colon[1])
		return NULL;
	for (size_t i = 0; i < sizeof backends / sizeof *backends; i++) {
		if (strlen(backends[i].scheme) == (size_t)(colon - source) &&
		    !strncmp(source, backends[i].scheme, colon - source)) {
			*arg = colon + 1;
			return &backends[i];
		}
	}
	return NULL;
}

int juno_secret_scheme_ok(const char *source)
{
	const char *arg;

	return find(source, &arg) != NULL;
}

int juno_secret_check(const char *source, const char *name)
{
	const char *arg;
	const struct secret_backend *be = find(source, &arg);

	return be ? be->check(arg, name) : -EINVAL;
}

int juno_secret_read(const char *source, const char *name, char *out, size_t cap)
{
	const char *arg;
	const struct secret_backend *be = find(source, &arg);
	int len;

	if (!be)
		return -EINVAL;
	len = be->read(arg, name, out, cap);
	while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r'))
		out[--len] = 0;
	if (len <= 0 || memchr(out, '\n', len) || memchr(out, '\r', len)) {
		explicit_bzero(out, cap);
		return len < 0 ? len : -EINVAL;
	}
	return len;
}
