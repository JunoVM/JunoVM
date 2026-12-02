/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Windows bodies for the POSIX surface declared in posix_compat.h.  Only
 * strndup and explicit_bzero do real work; the rest reports ENOSYS so the
 * portable core links and behaves honestly if it ever runs here. */
#include "posix_compat.h"

#ifdef _WIN32

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>	/* SecureZeroMemory */

int flock(int fd, int operation)
{
	(void)fd;
	(void)operation;
	errno = ENOSYS;
	return -1;
}

int openat(int dirfd, const char *path, int flags, ...)
{
	(void)dirfd;
	(void)path;
	(void)flags;
	errno = ENOSYS;
	return -1;
}

ssize_t readlink(const char *path, char *buf, size_t bufsiz)
{
	(void)path;
	(void)buf;
	(void)bufsiz;
	errno = ENOSYS;
	return -1;
}

char *realpath(const char *path, char *resolved_path)
{
	(void)path;
	(void)resolved_path;
	errno = ENOSYS;
	return NULL;
}

FILE *fmemopen(void *buf, size_t size, const char *mode)
{
	(void)buf;
	(void)size;
	(void)mode;
	errno = ENOSYS;
	return NULL;
}

FILE *open_memstream(char **ptr, size_t *sizeloc)
{
	(void)ptr;
	(void)sizeloc;
	errno = ENOSYS;
	return NULL;
}

char *strndup(const char *s, size_t n)
{
	size_t len = strnlen(s, n);
	char *out = malloc(len + 1);

	if (!out)
		return NULL;
	memcpy(out, s, len);
	out[len] = '\0';
	return out;
}

void explicit_bzero(void *buf, size_t len)
{
	SecureZeroMemory(buf, len);
}

uid_t geteuid(void)
{
	return 0;
}

int uname(struct utsname *buf)
{
	(void)buf;
	errno = ENOSYS;
	return -1;
}

#endif /* _WIN32 */
