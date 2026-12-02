/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* POSIX surface the portable core needs, force-included by `make win-core`
 * when cross syntax-checking the core with MinGW.  Everything here is either
 * a value or a declaration Windows lacks; definitions live in posix_compat.c. */
#ifndef JUNO_WIN_POSIX_COMPAT_H
#define JUNO_WIN_POSIX_COMPAT_H

#ifdef _WIN32

#include <stdio.h>	/* FILE for fmemopen, open_memstream */
#include <stddef.h>	/* size_t */
#include <sys/types.h>	/* ssize_t */

/* struct utsname and uname(): the shim under src/win/include/sys/utsname.h,
 * pulled in by relative path so this header also works without -Isrc/win/include */
#include "include/sys/utsname.h"

/* --- open(2) flags Windows does not have --- */
#ifndef O_CLOEXEC
#define O_CLOEXEC	0
#endif
#ifndef O_NOCTTY
#define O_NOCTTY	0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW	0
#endif
#ifndef O_PATH
#define O_PATH		0
#endif
#ifndef O_DIRECTORY
#define O_DIRECTORY	0
#endif

/* --- limits and errnos --- */
#ifndef NAME_MAX
#define NAME_MAX	255
#endif
#ifndef EKEYREJECTED
#define EKEYREJECTED	129
#endif

/* --- flock(2) operations --- */
#ifndef LOCK_SH
#define LOCK_SH		1
#endif
#ifndef LOCK_EX
#define LOCK_EX		2
#endif
#ifndef LOCK_NB
#define LOCK_NB		4
#endif
#ifndef LOCK_UN
#define LOCK_UN		8
#endif

/* --- mode predicates --- */
#ifndef S_ISLNK
#define S_ISLNK(m)	0
#endif

/* --- signals: MinGW's signal.h has no SIGCHLD (src/ns/ns.h:47) --- */
#ifndef SIGCHLD
#define SIGCHLD 17
#endif

/* uid_t/gid_t: MinGW's sys/types.h does not define them, and ns.h names both */
#ifndef JUNO_WIN_UID_T
#define JUNO_WIN_UID_T
typedef unsigned int uid_t;
typedef unsigned int gid_t;
#endif

/* --- functions Windows does not declare --- */
int flock(int fd, int operation);
int openat(int dirfd, const char *path, int flags, ...);
ssize_t readlink(const char *path, char *buf, size_t bufsiz);
char *realpath(const char *path, char *resolved_path);
FILE *fmemopen(void *buf, size_t size, const char *mode);
FILE *open_memstream(char **ptr, size_t *sizeloc);
char *strndup(const char *s, size_t n);
void explicit_bzero(void *buf, size_t len);
uid_t geteuid(void);
int uname(struct utsname *buf);

#endif /* _WIN32 */
#endif /* JUNO_WIN_POSIX_COMPAT_H */
