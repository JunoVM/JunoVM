/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Confined tar extraction of image layers: ustar, GNU long names, pax. */
#include "image.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/openat2.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <dirent.h>
#include <unistd.h>

#define BLK 512
#define XA_WH "user.overlay.whiteout"
#define XA_OPQ "user.overlay.opaque"

struct dirfix {
	char *path;
	mode_t mode;
	struct timespec mtime;
};

struct tx {
	int in;
	int root;
	char *err;
	size_t errlen;
	unsigned long skipped;
	struct dirfix *dirs;
	size_t ndirs, cap;
};

static int fail(struct tx *t, int e, const char *fmt, ...)
{
	va_list ap;

	if (t->err && t->errlen) {
		va_start(ap, fmt);
		vsnprintf(t->err, t->errlen, fmt, ap);
		va_end(ap);
	}
	return -e;
}

static int rd(int fd, void *buf, size_t n)
{
	size_t got = 0;

	while (got < n) {
		ssize_t r = read(fd, (char *)buf + got, n - got);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (r == 0)
			break;
		got += r;
	}
	return (int)(got == n ? 1 : got == 0 ? 0 : -EIO);
}

static int skip(struct tx *t, uint64_t size)
{
	char buf[16 * BLK];
	uint64_t left = (size + BLK - 1) / BLK * BLK;

	while (left) {
		size_t n = left > sizeof(buf) ? sizeof(buf) : left;
		if (rd(t->in, buf, n) != 1)
			return fail(t, EIO, "tar: truncated entry data");
		left -= n;
	}
	return 0;
}

static int num(const char *f, size_t len, uint64_t *out)
{
	uint64_t v = 0;
	size_t i = 0;

	if ((unsigned char)f[0] & 0x80) { /* GNU base-256 */
		if ((unsigned char)f[0] != 0x80)
			return -1;
		for (i = 1; i < len; i++) {
			if (v >> 56)
				return -1;
			v = v << 8 | (unsigned char)f[i];
		}
		*out = v;
		return 0;
	}
	while (i < len && f[i] == ' ')
		i++;
	for (; i < len && f[i] >= '0' && f[i] <= '7'; i++) {
		if (v >> 60)
			return -1;
		v = v * 8 + (f[i] - '0');
	}
	if (i < len && f[i] && f[i] != ' ')
		return -1;
	*out = v;
	return 0;
}

static struct open_how how_in(uint64_t flags)
{
	struct open_how h = { .flags = flags | O_CLOEXEC, .resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS };
	return h;
}

static int open_in(int root, const char *path, uint64_t flags)
{
	struct open_how h = how_in(flags);
	int fd = syscall(SYS_openat2, root, *path ? path : ".", &h, sizeof(h));
	return fd < 0 ? -errno : fd;
}

/* strip leading / and ./, reject .. components; returns 0 or -EINVAL */
static int clean(char *p)
{
	char *s = p, *d = p;

	while (*s) {
		char *e;
		size_t n;

		while (*s == '/')
			s++;
		if (!*s)
			break;
		e = strchr(s, '/');
		n = e ? (size_t)(e - s) : strlen(s);
		if (n == 1 && s[0] == '.') {
			s += n;
			continue;
		}
		if (n == 2 && s[0] == '.' && s[1] == '.')
			return -EINVAL;
		if (d != p)
			*d++ = '/';
		memmove(d, s, n);
		d += n;
		s += n;
	}
	*d = 0;
	return 0;
}

/* open the parent of path (creating missing dirs) and point *base at the last component */
static int parent(struct tx *t, char *path, char **base)
{
	char *slash = strrchr(path, '/');
	int fd, pfd;
	char *s;

	*base = slash ? slash + 1 : path;
	if (!slash)
		return open_in(t->root, "", O_PATH | O_DIRECTORY);
	*slash = 0;
	fd = open_in(t->root, path, O_PATH | O_DIRECTORY);
	if (fd != -ENOENT)
		goto out;
	pfd = open_in(t->root, "", O_PATH | O_DIRECTORY);
	s = path;
	for (;;) {
		char *e = strchr(s, '/');
		if (e)
			*e = 0;
		if (mkdirat(pfd, s, 0755) < 0 && errno != EEXIST) {
			fd = -errno;
			close(pfd);
			if (e)
				*e = '/';
			goto out;
		}
		close(pfd);
		/* resolve the whole prefix again from the root: symlinks stay confined */
		pfd = open_in(t->root, path, O_PATH | O_DIRECTORY);
		if (e)
			*e = '/';
		if (pfd < 0 || !e)
			break;
		s = e + 1;
	}
	fd = pfd;
out:
	*slash = '/';
	return fd;
}

/* make room for a new entry named base in pfd; directories stay when keepdir */
static int clear(int pfd, const char *base, int keepdir)
{
	struct stat st;

	if (fstatat(pfd, base, &st, AT_SYMLINK_NOFOLLOW) < 0)
		return errno == ENOENT ? 0 : -errno;
	if (S_ISDIR(st.st_mode)) {
		if (keepdir)
			return 1;
		if (unlinkat(pfd, base, AT_REMOVEDIR) < 0)
			return -errno;
		return 0;
	}
	if (unlinkat(pfd, base, 0) < 0)
		return -errno;
	return 0;
}

static int xget(int pfd, const char *base, const char *name, char *v, size_t n)
{
	int fd = openat(pfd, base, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	ssize_t r;

	if (fd < 0)
		return -errno;
	r = fgetxattr(fd, name, v, n);
	close(fd);
	return r < 0 ? -errno : (int)r;
}

static int xset(int pfd, const char *base, const char *name, const char *v, int dir)
{
	int fd = openat(pfd, base, (dir ? O_RDONLY | O_DIRECTORY : O_WRONLY) | O_NOFOLLOW | O_CLOEXEC);
	int r = 0;

	if (fd < 0)
		return -errno;
	if (fsetxattr(fd, name, v, strlen(v), 0) < 0)
		r = -errno;
	close(fd);
	return r;
}

static int add_dir(struct tx *t, const char *path, mode_t mode, uint64_t mtime)
{
	if (t->ndirs == t->cap) {
		size_t nc = t->cap ? t->cap * 2 : 64;
		struct dirfix *n;
		if (nc > JUNO_TAR_MAX_DIRS)
			return fail(t, E2BIG, "tar: more than %d directories", JUNO_TAR_MAX_DIRS);
		n = realloc(t->dirs, nc * sizeof(*n));
		if (!n)
			return fail(t, ENOMEM, "tar: out of memory");
		t->dirs = n;
		t->cap = nc;
	}
	t->dirs[t->ndirs].path = strdup(path);
	if (!t->dirs[t->ndirs].path)
		return fail(t, ENOMEM, "tar: out of memory");
	t->dirs[t->ndirs].mode = mode;
	t->dirs[t->ndirs].mtime.tv_sec = (time_t)mtime;
	t->dirs[t->ndirs].mtime.tv_nsec = 0;
	t->ndirs++;
	return 0;
}

/* .wh..wh..opq: the parent hides every lower entry; drop xattr whiteouts made so far */
static int opaque(struct tx *t, int pfd, const char *path)
{
	int fd = openat(pfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	DIR *d;
	struct dirent *de;
	char v[2];

	if (fd < 0)
		return fail(t, errno, "tar: %s: %s", path, strerror(errno));
	if (fsetxattr(fd, XA_OPQ, "y", 1, 0) < 0) {
		int e = errno;
		close(fd);
		return fail(t, e, "tar: %s: cannot set %s: %s", path, XA_OPQ, strerror(e));
	}
	d = fdopendir(fd);
	if (!d) {
		close(fd);
		return fail(t, errno, "tar: %s: %s", path, strerror(errno));
	}
	while ((de = readdir(d))) {
		int f;
		if (de->d_type != DT_REG)
			continue;
		f = openat(dirfd(d), de->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		if (f < 0)
			continue;
		if (fgetxattr(f, XA_WH, v, sizeof(v)) >= 0)
			unlinkat(dirfd(d), de->d_name, 0);
		close(f);
	}
	closedir(d);
	return 0;
}

/* .wh.NAME: an empty file marked user.overlay.whiteout; the parent gets opaque=x
 * so overlayfs looks for xattr whiteouts in it (unless it is already opaque) */
static int whiteout(struct tx *t, int pfd, const char *name, const char *path)
{
	char v[2];
	int r, fd;

	if (!*name || !strcmp(name, ".") || !strcmp(name, ".."))
		return fail(t, EINVAL, "tar: %s: bad whiteout", path);
	r = clear(pfd, name, 0);
	if (r < 0)
		return fail(t, -r, "tar: %s: %s", path, strerror(-r));
	r = xget(pfd, ".", XA_OPQ, v, sizeof(v));
	if (r == 1 && v[0] == 'y')
		return 0;
	fd = openat(pfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return fail(t, errno, "tar: %s: %s", path, strerror(errno));
	r = fsetxattr(fd, XA_WH, "", 0, 0) < 0 ? -errno : 0;
	close(fd);
	if (!r && xset(pfd, ".", XA_OPQ, "x", 1) < 0)
		r = -errno;
	if (r)
		return fail(t, -r, "tar: %s: cannot set overlay whiteout xattr: %s", path, strerror(-r));
	return 0;
}

static int copy_data(struct tx *t, int fd, uint64_t size, const char *path)
{
	char buf[16 * BLK];
	uint64_t left = (size + BLK - 1) / BLK * BLK, data = size;

	while (left) {
		size_t n = left > sizeof(buf) ? sizeof(buf) : left, w = n;
		if (rd(t->in, buf, n) != 1)
			return fail(t, EIO, "tar: %s: truncated data", path);
		if (w > data)
			w = data;
		for (size_t off = 0; off < w;) {
			ssize_t r = write(fd, buf + off, w - off);
			if (r < 0) {
				if (errno == EINTR)
					continue;
				return fail(t, errno, "tar: %s: write: %s", path, strerror(errno));
			}
			off += r;
		}
		data -= w;
		left -= n;
	}
	return 0;
}

struct ent {
	char type;
	char *path;
	char *link;
	uint64_t size;
	mode_t mode;
	uint64_t mtime;
};

static int entry(struct tx *t, struct ent *e)
{
	char *base;
	struct timespec ts[2] = { { (time_t)e->mtime, 0 }, { (time_t)e->mtime, 0 } };
	mode_t mode = e->mode & 0777; /* setuid/setgid/sticky dropped */
	int pfd, fd, r;
	char *slash;

	if (clean(e->path) < 0)
		return fail(t, EINVAL, "tar: %s: path contains ..", e->path);
	if (!*e->path) { /* the root itself */
		if (e->type == '5')
			return skip(t, e->size) ?: add_dir(t, "", mode, e->mtime);
		return fail(t, EINVAL, "tar: non-directory entry for the root");
	}
	if (e->type == '3' || e->type == '4' || e->type == '6') {
		t->skipped++;
		return skip(t, e->size);
	}
	pfd = parent(t, e->path, &base);
	if (pfd < 0)
		return fail(t, -pfd, "tar: %s: parent: %s", e->path, strerror(-pfd));
	/* an O_PATH parent is enough for the *at calls, not for xattrs: reopen */
	fd = openat(pfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	close(pfd);
	if (fd < 0)
		return fail(t, errno, "tar: %s: parent: %s", e->path, strerror(errno));
	pfd = fd;
	slash = base > e->path ? base - 1 : NULL;
	if (!strcmp(base, ".wh..wh..opq")) {
		if (slash)
			*slash = 0;
		r = opaque(t, pfd, slash ? e->path : ".");
		if (slash)
			*slash = '/';
		r = r ?: skip(t, e->size);
		close(pfd);
		return r;
	}
	if (!strncmp(base, ".wh.", 4)) {
		r = whiteout(t, pfd, base + 4, e->path);
		r = r ?: skip(t, e->size);
		close(pfd);
		return r;
	}
	switch (e->type) {
	case '5':
		r = clear(pfd, base, 1);
		if (r == 0 && mkdirat(pfd, base, 0700) < 0)
			r = -errno;
		if (r < 0) {
			r = fail(t, -r, "tar: %s: mkdir: %s", e->path, strerror(-r));
			break;
		}
		r = skip(t, e->size) ?: add_dir(t, e->path, mode, e->mtime);
		break;
	case '2':
		r = clear(pfd, base, 0);
		if (r == 0 && symlinkat(e->link, pfd, base) < 0)
			r = -errno;
		if (r < 0) {
			r = fail(t, -r, "tar: %s: symlink: %s", e->path, strerror(-r));
			break;
		}
		utimensat(pfd, base, ts, AT_SYMLINK_NOFOLLOW);
		r = skip(t, e->size);
		break;
	case '1': {
		int src;
		char pp[64];
		struct stat st;

		if (clean(e->link) < 0 || !*e->link) {
			r = fail(t, EINVAL, "tar: %s: bad hardlink target %s", e->path, e->link);
			break;
		}
		src = open_in(t->root, e->link, O_PATH | O_NOFOLLOW);
		if (src < 0) {
			r = fail(t, -src, "tar: %s: hardlink target %s: %s", e->path, e->link, strerror(-src));
			break;
		}
		if (fstat(src, &st) < 0 || S_ISDIR(st.st_mode)) {
			close(src);
			r = fail(t, EPERM, "tar: %s: hardlink to a directory", e->path);
			break;
		}
		r = clear(pfd, base, 0);
		if (r == 0 && linkat(src, "", pfd, base, AT_EMPTY_PATH) < 0) {
			/* AT_EMPTY_PATH needs CAP_DAC_READ_SEARCH on older kernels */
			snprintf(pp, sizeof(pp), "/proc/self/fd/%d", src);
			if (linkat(AT_FDCWD, pp, pfd, base, AT_SYMLINK_FOLLOW) < 0)
				r = -errno;
		}
		close(src);
		if (r < 0) {
			r = fail(t, -r, "tar: %s: link to %s: %s", e->path, e->link, strerror(-r));
			break;
		}
		r = skip(t, e->size);
		break;
	}
	default: /* '0', '\0', '7' and unknown types extract as regular files */
		r = clear(pfd, base, 0);
		if (r < 0) {
			r = fail(t, -r, "tar: %s: %s", e->path, strerror(-r));
			break;
		}
		fd = openat(pfd, base, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (fd < 0) {
			r = fail(t, errno, "tar: %s: create: %s", e->path, strerror(errno));
			break;
		}
		r = copy_data(t, fd, e->size, e->path);
		if (!r && (fchmod(fd, mode) < 0 || futimens(fd, ts) < 0))
			r = fail(t, errno, "tar: %s: %s", e->path, strerror(errno));
		close(fd);
		break;
	}
	close(pfd);
	return r;
}

/* pax records: "LEN key=value\n"; only path, linkpath and size matter */
static int pax(struct tx *t, uint64_t size, char **path, char **link, uint64_t *psize, int *has_size)
{
	char *buf, *p, *end;
	int r;

	if (size > JUNO_TAR_MAX_PAX)
		return fail(t, E2BIG, "tar: pax header of %llu bytes", (unsigned long long)size);
	buf = malloc(size + BLK);
	if (!buf)
		return fail(t, ENOMEM, "tar: out of memory");
	if (rd(t->in, buf, (size + BLK - 1) / BLK * BLK) != 1 && size) {
		free(buf);
		return fail(t, EIO, "tar: truncated pax header");
	}
	p = buf;
	end = buf + size;
	r = 0;
	while (p < end) {
		char *sp, *eq, *rec;
		unsigned long len = strtoul(p, &sp, 10);
		if (sp == p || *sp != ' ' || len < 5 || len > (unsigned long)(end - p) || p[len - 1] != '\n') {
			r = fail(t, EINVAL, "tar: malformed pax record");
			break;
		}
		rec = sp + 1;
		p[len - 1] = 0;
		eq = strchr(rec, '=');
		if (eq) {
			*eq++ = 0;
			if (strlen(eq) >= JUNO_TAR_MAX_NAME && (!strcmp(rec, "path") || !strcmp(rec, "linkpath"))) {
				r = fail(t, ENAMETOOLONG, "tar: pax %s too long", rec);
				break;
			}
			if (!strncmp(rec, "GNU.sparse.", 11)) {
				r = fail(t, ENOTSUP, "tar: sparse entry (pax %s) not supported", rec);
				break;
			}
			if (!strcmp(rec, "path")) {
				free(*path);
				*path = strdup(eq);
			} else if (!strcmp(rec, "linkpath")) {
				free(*link);
				*link = strdup(eq);
			} else if (!strcmp(rec, "size")) {
				char *x;
				errno = 0;
				*psize = strtoull(eq, &x, 10);
				if (errno || *x || x == eq) {
					r = fail(t, EINVAL, "tar: bad pax size");
					break;
				}
				*has_size = 1;
			}
		}
		p += len;
	}
	free(buf);
	return r;
}

/* GNU 'L'/'K': the next entry's name or link target as data */
static int longname(struct tx *t, uint64_t size, char **out)
{
	char *buf;

	if (size == 0 || size > JUNO_TAR_MAX_NAME)
		return fail(t, ENAMETOOLONG, "tar: GNU long name of %llu bytes", (unsigned long long)size);
	buf = malloc((size + BLK - 1) / BLK * BLK + 1);
	if (!buf)
		return fail(t, ENOMEM, "tar: out of memory");
	if (rd(t->in, buf, (size + BLK - 1) / BLK * BLK) != 1) {
		free(buf);
		return fail(t, EIO, "tar: truncated GNU long name");
	}
	buf[size] = 0;
	free(*out);
	*out = buf;
	return 0;
}

static int run(struct tx *t)
{
	unsigned char h[BLK];
	char *xpath = NULL, *xlink = NULL;
	uint64_t xsize = 0;
	int has_xsize = 0, r = 0, zeros = 0;

	for (;;) {
		uint64_t sum = 0, want, size, mode, mtime;
		struct ent e;
		char name[257], link[101];
		int k = rd(t->in, h, BLK);

		if (k == 0)
			break;
		if (k < 0) {
			r = fail(t, EIO, "tar: truncated header");
			break;
		}
		for (k = 0; k < BLK && !h[k]; k++)
			;
		if (k == BLK) {
			if (++zeros == 2)
				break;
			continue;
		}
		zeros = 0;
		for (k = 0; k < BLK; k++)
			sum += (k >= 148 && k < 156) ? ' ' : h[k];
		if (num((char *)h + 148, 8, &want) < 0 || want != sum) {
			r = fail(t, EINVAL, "tar: bad header checksum (not a tar stream?)");
			break;
		}
		if (num((char *)h + 124, 12, &size) < 0 || num((char *)h + 100, 8, &mode) < 0 ||
		    num((char *)h + 136, 12, &mtime) < 0) {
			r = fail(t, EINVAL, "tar: bad numeric header field");
			break;
		}
		switch (h[156]) {
		case 'x':
			r = pax(t, size, &xpath, &xlink, &xsize, &has_xsize);
			if (r)
				goto out;
			continue;
		case 'g':
			if ((r = skip(t, size)))
				goto out;
			continue;
		case 'L':
			if ((r = longname(t, size, &xpath)))
				goto out;
			continue;
		case 'K':
			if ((r = longname(t, size, &xlink)))
				goto out;
			continue;
		case 'S':
			r = fail(t, ENOTSUP, "tar: GNU sparse entry not supported");
			goto out;
		}
		if (has_xsize)
			size = xsize;
		name[0] = 0;
		if (!memcmp(h + 257, "ustar", 5) && h[345])
			snprintf(name, sizeof(name), "%.155s/", (char *)h + 345);
		{
			size_t l = strlen(name), n = strnlen((char *)h, 100);
			memcpy(name + l, h, n);
			name[l + n] = 0;
		}
		memcpy(link, h + 157, 100);
		link[100] = 0;
		e.type = (char)h[156];
		e.path = xpath ? xpath : name;
		e.link = xlink ? xlink : link;
		e.size = size;
		e.mode = (mode_t)mode;
		e.mtime = mtime;
		r = entry(t, &e);
		free(xpath);
		free(xlink);
		xpath = xlink = NULL;
		has_xsize = 0;
		if (r)
			goto out;
	}
out:
	free(xpath);
	free(xlink);
	return r;
}

static void fix_dirs(struct tx *t)
{
	/* deepest last-seen first, so a parent's mtime is set after its children */
	for (size_t i = t->ndirs; i-- > 0;) {
		struct dirfix *d = &t->dirs[i];
		int fd = open_in(t->root, d->path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
		struct timespec ts[2] = { d->mtime, d->mtime };
		if (fd >= 0) {
			fchmod(fd, d->mode);
			futimens(fd, ts);
			close(fd);
		}
	}
}

static pid_t decompressor(int in, const char *compress, int *out)
{
	int p[2];
	pid_t pid;

	if (pipe2(p, O_CLOEXEC) < 0)
		return -errno;
	pid = fork();
	if (pid < 0) {
		int e = errno;
		close(p[0]);
		close(p[1]);
		return -e;
	}
	if (pid == 0) {
		if (dup2(in, 0) < 0 || dup2(p[1], 1) < 0)
			_exit(126);
		if (syscall(SYS_close_range, 3U, ~0U, 0U) < 0)
			for (int fd = 3; fd < 1024; fd++)
				close(fd);
		execlp(compress, compress, "-dc", (char *)NULL);
		_exit(127);
	}
	close(p[1]);
	*out = p[0];
	return pid;
}

int juno_tar_extract(int tarfd, int dirfd, const char *compress, char *err, size_t errlen)
{
	struct tx t = { .in = tarfd, .root = dirfd, .err = err, .errlen = errlen };
	pid_t pid = 0;
	int r, st;

	if (err && errlen)
		err[0] = 0;
	if (compress && strcmp(compress, "gzip") && strcmp(compress, "xz") && strcmp(compress, "zstd"))
		return fail(&t, EINVAL, "tar: unknown compression %s", compress);
	if (compress) {
		pid = decompressor(tarfd, compress, &t.in);
		if (pid < 0)
			return fail(&t, (int)-pid, "tar: cannot start %s: %s", compress, strerror((int)-pid));
	}
	r = run(&t);
	if (!r)
		fix_dirs(&t);
	if (pid > 0) {
		if (r) /* stop the decompressor without draining the rest */
			kill(pid, SIGTERM);
		else { /* trailing padding after the end blocks */
			char buf[4096];
			while (read(t.in, buf, sizeof(buf)) > 0)
				;
		}
		close(t.in);
		while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
			;
		if (!r && (!WIFEXITED(st) || WEXITSTATUS(st))) {
			if (WIFEXITED(st) && WEXITSTATUS(st) == 127)
				r = fail(&t, ENOENT, "tar: %s not found on this host", compress);
			else
				r = fail(&t, EIO, "tar: %s failed (corrupt or truncated input)", compress);
		}
	}
	for (size_t i = 0; i < t.ndirs; i++)
		free(t.dirs[i].path);
	free(t.dirs);
	if (!r && t.skipped && err && errlen)
		snprintf(err, errlen, "tar: skipped %lu device/fifo entries", t.skipped);
	return r;
}
