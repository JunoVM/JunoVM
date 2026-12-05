/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Snapshots and forks of named overlay cells.
 *
 * A snapshot is a copy of the cell's overlay upper (and of the rw binds its spec marks with
 * snapshot-include) under <data>/NAME/snapshots/TAG. The copy runs in a child that sits in a user
 * namespace mapping the caller and its subuid range, like juno_rmtree, so files owned by cell ids
 * keep their owners. A fork uses the snapshot's upper as an extra read-only lower layer. */
#include "internal.h"
#include "ns/ns.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#ifndef FICLONE
#define FICLONE _IOW(0x94, 9, int)
#endif
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif

/* every path built here starts from the state dir or from a spec path checked against PATHB, so the
 * 2 * PATHB buffers below cannot truncate */
#pragma GCC diagnostic ignored "-Wformat-truncation"
#define PATHB 1100
#define PB (PATHB * 2)
#define TAG_MAX 64
#define COPY_BUF (1 << 16)
#define REL_MAX 4096
#define DEPTH_MAX 2048
#define MANIFEST "manifest"
#define MSG_MAX 240

/* --- the tree copy (runs in the forked child) --- */

struct hl { dev_t dev; ino_t ino; char *path; };

struct cp_result { int err; uint64_t bytes; char msg[MSG_MAX]; };

struct cp {
	struct cp_result *res;
	int root;			/* destination root, for hard links */
	char rel[REL_MAX];		/* destination path below the root while it fits */
	struct hl *tab;
	size_t cap, n;
	int no_clone, no_cfr, max_depth;
	char *buf;
};

static int cp_fail(struct cp *c, int err, const char *fmt, ...) __attribute__((format(printf, 3, 4)));

static int cp_fail(struct cp *c, int err, const char *fmt, ...)
{
	va_list ap;

	if (!c->res->err) {
		va_start(ap, fmt);
		vsnprintf(c->res->msg, sizeof c->res->msg, fmt, ap);
		va_end(ap);
		c->res->err = err;
	}
	return -1;
}

static size_t hl_slot(const struct cp *c, dev_t dev, ino_t ino)
{
	size_t i = (size_t)((ino * 0x9e3779b97f4a7c15ull) ^ dev) & (c->cap - 1);

	while (c->tab[i].path && (c->tab[i].ino != ino || c->tab[i].dev != dev))
		i = (i + 1) & (c->cap - 1);
	return i;
}

static const char *hl_find(const struct cp *c, dev_t dev, ino_t ino)
{
	return c->cap ? c->tab[hl_slot(c, dev, ino)].path : NULL;
}

static int hl_add(struct cp *c, dev_t dev, ino_t ino, const char *path)
{
	size_t i;
	char *copy = strdup(path);

	if (!copy)
		return cp_fail(c, ENOMEM, "out of memory");
	if ((c->n + 1) * 2 > c->cap) {
		struct hl *old = c->tab;
		size_t oldcap = c->cap;

		c->cap = c->cap ? c->cap * 2 : 256;
		c->tab = calloc(c->cap, sizeof *c->tab);
		if (!c->tab) {
			c->tab = old;
			c->cap = oldcap;
			free(copy);
			return cp_fail(c, ENOMEM, "out of memory");
		}
		for (size_t k = 0; k < oldcap; k++) {
			if (old[k].path)
				c->tab[hl_slot(c, old[k].dev, old[k].ino)] = old[k];
		}
		free(old);
	}
	i = hl_slot(c, dev, ino);
	c->tab[i] = (struct hl){ dev, ino, copy };
	c->n++;
	return 0;
}

/* user.* and trusted.* (overlay's whiteout, opaque and redirect markers live there) must arrive;
 * what the destination refuses of security.* and system.* is not fatal */
static int cp_xattrs(struct cp *c, int sfd, int dfd, const char *what)
{
	ssize_t len = flistxattr(sfd, NULL, 0);
	char *names, *value = NULL;
	int rc = 0;

	if (len <= 0)
		return 0;
	names = malloc(len);
	if (!names)
		return cp_fail(c, ENOMEM, "out of memory");
	len = flistxattr(sfd, names, len);
	for (ssize_t off = 0; len > 0 && off < len && !rc; off += strlen(names + off) + 1) {
		const char *name = names + off;
		ssize_t size = fgetxattr(sfd, name, NULL, 0);

		if (size < 0) {
			rc = cp_fail(c, errno, "read xattr %s of %s: %s", name, what, strerror(errno));
			break;
		}
		free(value);
		value = malloc(size ? size : 1);
		if (!value || (size = fgetxattr(sfd, name, value, size)) < 0) {
			rc = cp_fail(c, value ? errno : ENOMEM, "read xattr %s of %s", name, what);
			break;
		}
		if (fsetxattr(dfd, name, value, size, 0) < 0 && (strncmp(name, "security.", 9) && strncmp(name, "system.", 7)))
			rc = cp_fail(c, errno, "copy xattr %s of %s: %s", name, what, strerror(errno));
	}
	free(value);
	free(names);
	return rc;
}

static int cp_rw(struct cp *c, int ifd, int ofd, off_t from, off_t to)
{
	while (from < to) {
		size_t want = to - from < COPY_BUF ? (size_t)(to - from) : COPY_BUF;
		ssize_t got = pread(ifd, c->buf, want, from), put = 0;

		if (got < 0)
			return cp_fail(c, errno, "read: %s", strerror(errno));
		if (got == 0)
			break;
		while (put < got) {
			ssize_t w = pwrite(ofd, c->buf + put, got - put, from + put);

			if (w < 0)
				return cp_fail(c, errno, "write: %s", strerror(errno));
			put += w;
		}
		from += got;
	}
	return 0;
}

static int cp_range(struct cp *c, int ifd, int ofd, off_t from, off_t to)
{
	off_t in = from, out = from;

	while (!c->no_cfr && in < to) {
		ssize_t n = copy_file_range(ifd, &in, ofd, &out, to - in, 0);

		if (n < 0) {
			if (errno != EXDEV && errno != EINVAL && errno != ENOSYS && errno != EOPNOTSUPP && errno != EBADF)
				return cp_fail(c, errno, "copy: %s", strerror(errno));
			c->no_cfr = 1;
		} else if (n == 0) {
			return 0;
		}
	}
	return in < to ? cp_rw(c, ifd, ofd, in, to) : 0;
}

/* reflink when the filesystem can, else the data extents only (holes stay holes) */
static int cp_data(struct cp *c, int ifd, int ofd, off_t size)
{
	off_t pos = 0;

	if (!c->no_clone && size > 0) {
		if (ioctl(ofd, FICLONE, ifd) == 0)
			return 0;
		if (errno == ENOSPC || errno == EDQUOT || errno == EIO)
			return cp_fail(c, errno, "clone: %s", strerror(errno));
		c->no_clone = 1;
	}
	while (pos < size) {
		off_t data = lseek(ifd, pos, SEEK_DATA), hole;

		if (data < 0) {
			if (errno == ENXIO)
				break;
			data = pos;
			hole = size;
		} else if ((hole = lseek(ifd, data, SEEK_HOLE)) < 0 || hole > size) {
			hole = size;
		}
		if (cp_range(c, ifd, ofd, data, hole))
			return -1;
		pos = hole;
	}
	if (ftruncate(ofd, size) < 0)
		return cp_fail(c, errno, "truncate: %s", strerror(errno));
	return 0;
}

static size_t rel_push(struct cp *c, size_t len, const char *name)
{
	size_t nl = strlen(name);

	if (len + 1 + nl < sizeof c->rel) {
		c->rel[len] = '/';
		memcpy(c->rel + len + 1, name, nl + 1);
	}
	return len + 1 + nl;
}

static int cp_dir(struct cp *c, int sfd, int dfd, size_t rellen, int depth);

static int cp_entry(struct cp *c, int sfd, int dfd, const char *name, const struct stat *st, size_t rellen, int depth)
{
	struct timespec ts[2] = { st->st_atim, st->st_mtim };
	size_t elen = rel_push(c, rellen, name);
	int rc = 0;

	if (!S_ISDIR(st->st_mode) && st->st_nlink > 1) {
		const char *first = hl_find(c, st->st_dev, st->st_ino);

		if (first) {
			if (linkat(c->root, first, dfd, name, 0) < 0)
				return cp_fail(c, errno, "hard link %s: %s", name, strerror(errno));
			return 0;
		}
		if (elen >= sizeof c->rel)
			return cp_fail(c, ENAMETOOLONG, "hard-linked file %s is too deep to track", name);
		if (hl_add(c, st->st_dev, st->st_ino, c->rel + 1))
			return -1;
	}

	if (S_ISDIR(st->st_mode)) {
		int nsfd, ndfd;

		if (depth + 1 > c->max_depth)
			return cp_fail(c, ELOOP, "directory tree deeper than %d levels at %s", c->max_depth, name);
		if (mkdirat(dfd, name, 0700) < 0)
			return cp_fail(c, errno, "mkdir %s: %s", name, strerror(errno));
		nsfd = openat(sfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		ndfd = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if (nsfd < 0 || ndfd < 0) {
			rc = cp_fail(c, errno, "open directory %s: %s", name, strerror(errno));
		} else {
			rc = cp_xattrs(c, nsfd, ndfd, name) || cp_dir(c, nsfd, ndfd, elen, depth + 1);
			if (!rc && (fchown(ndfd, st->st_uid, st->st_gid) < 0 || fchmod(ndfd, st->st_mode & 07777) < 0))
				rc = cp_fail(c, errno, "owner or mode of %s: %s", name, strerror(errno));
			if (!rc && futimens(ndfd, ts) < 0)
				rc = cp_fail(c, errno, "times of %s: %s", name, strerror(errno));
		}
		if (nsfd >= 0)
			close(nsfd);
		if (ndfd >= 0)
			close(ndfd);
		return rc ? -1 : 0;
	}
	if (S_ISREG(st->st_mode)) {
		struct stat now;
		int ifd = openat(sfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC), ofd;

		if (ifd < 0)
			return cp_fail(c, errno, "open %s: %s", name, strerror(errno));
		if (fstat(ifd, &now) < 0 || !S_ISREG(now.st_mode)) {
			close(ifd);
			return cp_fail(c, EIO, "%s changed while it was copied", name);
		}
		ofd = openat(dfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		if (ofd < 0) {
			close(ifd);
			return cp_fail(c, errno, "create %s: %s", name, strerror(errno));
		}
		rc = cp_data(c, ifd, ofd, now.st_size);
		if (!rc && fchown(ofd, st->st_uid, st->st_gid) < 0)
			rc = cp_fail(c, errno, "owner of %s: %s (files owned by cell ids need newuidmap)", name, strerror(errno));
		if (!rc)
			rc = cp_xattrs(c, ifd, ofd, name);
		if (!rc && fchmod(ofd, st->st_mode & 07777) < 0)
			rc = cp_fail(c, errno, "mode of %s: %s", name, strerror(errno));
		if (!rc && futimens(ofd, ts) < 0)
			rc = cp_fail(c, errno, "times of %s: %s", name, strerror(errno));
		if (!rc) {
			c->res->bytes += now.st_size;
		}
		close(ifd);
		if (close(ofd) < 0 && !rc)
			rc = cp_fail(c, errno, "write %s: %s", name, strerror(errno));
		return rc ? -1 : 0;
	}
	if (S_ISLNK(st->st_mode)) {
		char target[PATH_MAX + 1];
		ssize_t n = readlinkat(sfd, name, target, PATH_MAX);

		if (n < 0)
			return cp_fail(c, errno, "readlink %s: %s", name, strerror(errno));
		target[n] = 0;
		if (symlinkat(target, dfd, name) < 0)
			return cp_fail(c, errno, "symlink %s: %s", name, strerror(errno));
		if (fchownat(dfd, name, st->st_uid, st->st_gid, AT_SYMLINK_NOFOLLOW) < 0)
			return cp_fail(c, errno, "owner of %s: %s", name, strerror(errno));
		if (utimensat(dfd, name, ts, AT_SYMLINK_NOFOLLOW) < 0)
			return cp_fail(c, errno, "times of %s: %s", name, strerror(errno));
		return 0;
	}
	/* device nodes (overlay whiteouts are 0:0), fifos, sockets */
	if (mknodat(dfd, name, st->st_mode, st->st_rdev) < 0)
		return cp_fail(c, errno, "create %s: %s", name, strerror(errno));
	if (fchownat(dfd, name, st->st_uid, st->st_gid, AT_SYMLINK_NOFOLLOW) < 0 ||
	    fchmodat(dfd, name, st->st_mode & 07777, 0) < 0)
		return cp_fail(c, errno, "owner or mode of %s: %s", name, strerror(errno));
	if (utimensat(dfd, name, ts, AT_SYMLINK_NOFOLLOW) < 0)
		return cp_fail(c, errno, "times of %s: %s", name, strerror(errno));
	return 0;
}

static int cp_dir(struct cp *c, int sfd, int dfd, size_t rellen, int depth)
{
	int dup_fd = dup(sfd);
	DIR *dir = dup_fd < 0 ? NULL : fdopendir(dup_fd);
	struct dirent *e;
	int rc = 0;

	if (!dir) {
		if (dup_fd >= 0)
			close(dup_fd);
		return cp_fail(c, errno, "read directory: %s", strerror(errno));
	}
	while (!rc && (e = readdir(dir))) {
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (fstatat(sfd, e->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
			if (errno != ENOENT)
				rc = cp_fail(c, errno, "stat %s: %s", e->d_name, strerror(errno));
			continue;
		}
		rc = cp_entry(c, sfd, dfd, e->d_name, &st, rellen, depth);
	}
	closedir(dir);
	return rc;
}

struct cp_job { const char *src, *dst; struct cp_result *res; };

static int cp_job(void *arg)
{
	struct cp_job *job = arg;
	struct cp c = { .res = job->res };
	struct rlimit lim;
	struct stat st;
	int sfd, dfd, rc = 0;

	umask(0);
	signal(SIGXFSZ, SIG_IGN);
	c.max_depth = DEPTH_MAX;
	if (getrlimit(RLIMIT_NOFILE, &lim) == 0) {
		lim.rlim_cur = lim.rlim_max;
		setrlimit(RLIMIT_NOFILE, &lim);
		if (lim.rlim_cur != RLIM_INFINITY && (long)lim.rlim_cur / 3 - 20 < c.max_depth)
			c.max_depth = (int)(lim.rlim_cur / 3) - 20;
	}
	c.buf = malloc(COPY_BUF);
	sfd = open(job->src, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (!c.buf || sfd < 0 || fstat(sfd, &st) < 0) {
		cp_fail(&c, c.buf ? errno : ENOMEM, "open %s: %s", job->src, strerror(c.buf ? errno : ENOMEM));
		return 1;
	}
	if (mkdir(job->dst, 0700) < 0) {
		cp_fail(&c, errno, "create %s: %s", job->dst, strerror(errno));
		return 1;
	}
	dfd = open(job->dst, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dfd < 0) {
		cp_fail(&c, errno, "open %s: %s", job->dst, strerror(errno));
		return 1;
	}
	c.root = dfd;
	rc = cp_xattrs(&c, sfd, dfd, job->src) || cp_dir(&c, sfd, dfd, 0, 0);
	if (!rc && (fchown(dfd, st.st_uid, st.st_gid) < 0 || fchmod(dfd, st.st_mode & 07777) < 0))
		rc = cp_fail(&c, errno, "owner or mode of %s: %s", job->src, strerror(errno));
	return rc ? 1 : 0;
}

/* Copy tree src to the new directory dst, owners and all; *bytes gets the regular-file bytes. */
static int copy_tree(const char *src, const char *dst, uint64_t *bytes)
{
	struct cp_result *res = mmap(NULL, sizeof *res, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	struct cp_job job = { src, dst, res };
	char why[200], note[8];
	int mode = getuid() == 0 ? 0 : juno_idmap_full_available(note, sizeof note) ? 2 : 1, rc;

	if (res == MAP_FAILED)
		return -ENOMEM;
	for (;; mode--) {
		memset(res, 0, sizeof *res);
		rc = ns_fork_mapped(mode, cp_job, &job, why, sizeof why);
		if (rc != -EPERM || mode == 0)
			break;
	}
	if (rc < 0) {
		juno_seterr("copy %s: %s", src, why[0] ? why : strerror(-rc));
	} else if (rc > 0) {
		juno_seterr("%s", res->msg[0] ? res->msg : "copy failed");
		rc = res->err ? -res->err : -EIO;
	} else if (bytes) {
		*bytes += res->bytes;
	}
	munmap(res, sizeof *res);
	return rc;
}

/* --- state layout and manifest --- */

static int valid_tag(const char *tag)
{
	size_t len = tag ? strlen(tag) : 0;

	if (len < 1 || len > TAG_MAX || tag[0] == '.')	/* dot names are the state dir's own */
		return 0;
	for (size_t i = 0; i < len; i++) {
		char ch = tag[i];

		if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
		      ch == '_' || ch == '.' || ch == '-'))
			return 0;
	}
	return 1;
}

static int check_tag(const char *tag)
{
	if (valid_tag(tag))
		return 0;
	juno_seterr("bad snapshot tag '%s': use 1 to %d of letters, digits, '.', '_' and '-', not starting with '.'", tag ? tag : "", TAG_MAX);
	return -EINVAL;
}

/* the cell's data dir, which must exist */
static int cell_dirs(const char *name, char *data, size_t len)
{
	char runtime[PATHB], d[PATHB];

	if (!juno_valid_name(name) || juno_dirs(name, runtime, d, sizeof runtime) < 0) {
		juno_seterr("bad cell name '%s'", name ? name : "");
		return -EINVAL;
	}
	if (access(d, F_OK) < 0) {
		juno_seterr("no such cell '%s'", name);
		return -ENOENT;
	}
	snprintf(data, len, "%s", d);
	return 0;
}

static uint64_t fnv64(const char *text, size_t len)
{
	uint64_t h = 1469598103934665603ull;

	for (size_t i = 0; i < len; i++)
		h = (h ^ (unsigned char)text[i]) * 1099511628211ull;
	return h;
}

struct manifest {
	char tag[TAG_MAX + 1], hash[17];
	int64_t created;
	uint64_t size;
	char **inc;
	int ninc;
};

static void manifest_free(struct manifest *m)
{
	for (int i = 0; i < m->ninc; i++)
		free(m->inc[i]);
	free(m->inc);
	m->inc = NULL;
	m->ninc = 0;
}

static int manifest_key(void *ud, const char *key, const char *value)
{
	struct manifest *m = ud;

	if (!strcmp(key, "tag") && strlen(value) <= TAG_MAX)
		strcpy(m->tag, value);
	else if (!strcmp(key, "spec-hash") && strlen(value) == 16)
		strcpy(m->hash, value);
	else if (!strcmp(key, "created"))
		m->created = strtoll(value, NULL, 10);
	else if (!strcmp(key, "size"))
		m->size = strtoull(value, NULL, 10);
	else if (!strcmp(key, "include")) {
		char *copy = strdup(value);

		if (!copy || juno_append(&m->inc, &m->ninc, copy))
			return -1;
	}
	return 0;
}

static int manifest_read(const char *dir, struct manifest *m)
{
	char path[PB];
	FILE *fp;
	int rc;

	memset(m, 0, sizeof *m);
	snprintf(path, sizeof path, "%s/" MANIFEST, dir);
	if (!(fp = fopen(path, "re")))
		return -errno;
	rc = juno_kv_read(fp, path, manifest_key, m);
	fclose(fp);
	if (rc || !m->tag[0]) {
		manifest_free(m);
		return rc ? rc : -EINVAL;
	}
	return 0;
}

static int manifest_write(int dirfd, const struct manifest *m)
{
	char *text = NULL;
	size_t len = 0;
	FILE *mem = open_memstream(&text, &len);
	char num[32];
	int rc;

	if (!mem)
		return -ENOMEM;
	fputs("version = 1\n", mem);
	juno_put_key_value(mem, "tag", m->tag);
	snprintf(num, sizeof num, "%lld", (long long)m->created);
	juno_put_key_value(mem, "created", num);
	juno_put_key_value(mem, "spec-hash", m->hash);
	snprintf(num, sizeof num, "%llu", (unsigned long long)m->size);
	juno_put_key_value(mem, "size", num);
	for (int i = 0; i < m->ninc; i++)
		juno_put_key_value(mem, "include", m->inc[i]);
	fclose(mem);
	rc = juno_put_file_at(dirfd, MANIFEST, text, len);
	free(text);
	return rc;
}

static int spec_hash(const juno_spec *spec, char out[17])
{
	char *text = NULL;
	size_t len = 0;
	FILE *mem = open_memstream(&text, &len);
	int rc;

	if (!mem)
		return -ENOMEM;
	rc = juno_spec_write(spec, mem);
	fclose(mem);
	if (!rc)
		snprintf(out, 17, "%016llx", (unsigned long long)fnv64(text, len));
	free(text);
	return rc;
}

static int load_cell_spec(const char *data, juno_spec **spec)
{
	char path[PB];

	snprintf(path, sizeof path, "%s/spec", data);
	return juno_spec_load(path, spec);
}

/* the cell's overlay upper; a cell on another root kind has nothing to snapshot */
static int upper_of(const juno_spec *spec, const char *data, const char *name, char *out, size_t len)
{
	if (spec->root_kind != JUNO_ROOT_OVERLAY && spec->root_kind != JUNO_ROOT_IMAGE) {
		juno_seterr("cell '%s' has no overlay root, so there is nothing to snapshot", name);
		return -EINVAL;
	}
	if (spec->root_path && strlen(spec->root_path) >= PATHB) {
		juno_seterr("the overlay upper path of '%s' is too long", name);
		return -ENAMETOOLONG;
	}
	if (spec->root_path)
		snprintf(out, len, "%s", spec->root_path);
	else
		snprintf(out, len, "%s/upper", data);
	return 0;
}

/* no start recorded and nothing in the upper (cells from before the marker count by their upper) */
static bool never_started(const char *data, const char *upper)
{
	char path[PATHB + 16];
	DIR *d;
	struct dirent *e;
	bool empty = true;

	snprintf(path, sizeof path, "%s/started", data);
	if (access(path, F_OK) == 0)
		return false;
	if (!(d = opendir(upper)))
		return errno == ENOENT;
	while (empty && (e = readdir(d)))
		empty = !strcmp(e->d_name, ".") || !strcmp(e->d_name, "..");
	closedir(d);
	return empty;
}

/* the host source of the rw bind (a cow bind: its upper) at cell path dst */
static struct juno_mount *rw_bind(const juno_spec *spec, const char *dst)
{
	for (int i = 0; i < spec->nmounts; i++) {
		struct juno_mount *m = &spec->mounts[i];

		if ((m->kind == JUNO_MOUNT_BIND || m->kind == JUNO_MOUNT_COW) && !(m->flags & JUNO_MNT_RO) && m->src && !strcmp(m->dst, dst) &&
		    strlen(m->src) < PATHB)
			return m;
	}
	return NULL;
}

static int snaps_dir(const char *data, char *out, size_t len, int create)
{
	snprintf(out, len, "%s/snapshots", data);
	if (create)
		return juno_mkdir_secure(out, 2);
	return 0;
}

/* held for the length of a snapshot, restore, fork or removal of one cell's snapshots */
static int snaps_lock(const char *snaps, int *fd)
{
	char path[PB];

	snprintf(path, sizeof path, "%s/.lock", snaps);
	*fd = open(path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (*fd < 0)
		return -errno;
	if (flock(*fd, LOCK_EX | LOCK_NB) < 0) {
		close(*fd);
		*fd = -1;
		juno_seterr("another snapshot operation on this cell is in progress");
		return -EBUSY;
	}
	return 0;
}

/* the snapshot TAG's directory with its manifest read; -ENOENT when there is none */
static int find_snapshot(const char *data, const char *tag, char *dir, size_t len, struct manifest *m)
{
	int rc;

	snprintf(dir, len, "%s/snapshots/%s", data, tag);
	rc = manifest_read(dir, m);
	if (rc) {
		juno_seterr("no snapshot '%s'", tag);
		return rc == -ENOENT ? -ENOENT : rc;
	}
	return 0;
}

static void drop_stale_stages(const char *snaps)
{
	DIR *dir = opendir(snaps);
	struct dirent *e;

	while (dir && (e = readdir(dir))) {
		int pid;
		char path[PB];

		if (strncmp(e->d_name, ".tmp-", 5) || (pid = atoi(e->d_name + 5)) <= 0 ||
		    (kill(pid, 0) == 0 || errno != ESRCH))
			continue;
		snprintf(path, sizeof path, "%s/%s", snaps, e->d_name);
		juno_rmtree(path);
	}
	if (dir)
		closedir(dir);
}

/* --- snapshot --- */

int juno_snapshot(const char *name, const char *tag, uint64_t *size_out)
{
	if (juno_broker_active())
		return juno_bc_snapshot(name, tag, size_out);
	char data[PATHB], snaps[PB], stage[PB], dst[PB], src[PB], final[PB], upper[PB];
	struct manifest m = { 0 };
	juno_spec *spec = NULL;
	struct stat st;
	int rc, lock = -1, held = -1, stage_made = 0, stagefd;
	uint64_t bytes = 0;

	if ((rc = check_tag(tag)) || (rc = cell_dirs(name, data, sizeof data)))
		return rc;
	if ((rc = load_cell_spec(data, &spec)))
		return rc;
	if ((rc = upper_of(spec, data, name, upper, sizeof upper)))
		goto out;
	for (int i = 0; i < spec->nsnap_inc; i++) {
		const struct juno_mount *mnt = rw_bind(spec, spec->snap_inc[i]);

		if (!mnt) {
			juno_seterr("snapshot-include %s is not the destination of a read-write bind of '%s'", spec->snap_inc[i], name);
			rc = -EINVAL;
			goto out;
		}
		if (stat(mnt->src, &st) < 0 || !S_ISDIR(st.st_mode)) {
			juno_seterr("snapshot-include %s: %s is not a directory", spec->snap_inc[i], mnt->src);
			rc = -EINVAL;
			goto out;
		}
	}
	if ((rc = snaps_dir(data, snaps, sizeof snaps, 1)) || (rc = snaps_lock(snaps, &lock)))
		goto out;
	snprintf(final, sizeof final, "%s/%s", snaps, tag);
	if (access(final, F_OK) == 0) {
		juno_seterr("snapshot '%s' of '%s' already exists", tag, name);
		rc = -EEXIST;
		goto out;
	}
	drop_stale_stages(snaps);
	snprintf(stage, sizeof stage, "%s/.tmp-%d", snaps, (int)getpid());
	if (mkdir(stage, 0700) < 0 || (snprintf(dst, sizeof dst, "%s/inc", stage), mkdir(dst, 0700) < 0)) {
		rc = -errno;
		juno_seterr("create %s: %s", stage, strerror(errno));
		goto out;
	}
	stage_made = 1;

	if (juno_cell_running(name)) {
		rc = juno_freeze_hold(name, &held);
		if (rc == -ESRCH)	/* it ended meanwhile */
			rc = 0;
		if (rc)
			goto out;
	}

	snprintf(dst, sizeof dst, "%s/upper", stage);
	if (never_started(data, upper)) {
		juno_seterr("cell '%s' has never started, so there is nothing to snapshot", name);
		rc = -ENOENT;
	} else if (lstat(upper, &st) < 0 && errno == ENOENT) {
		if (mkdir(dst, 0755) < 0)
			rc = -errno;
	} else {
		rc = copy_tree(upper, dst, &bytes);
	}
	for (int i = 0; !rc && i < spec->nsnap_inc; i++) {
		snprintf(src, sizeof src, "%s", rw_bind(spec, spec->snap_inc[i])->src);
		snprintf(dst, sizeof dst, "%s/inc/%d", stage, i);
		rc = copy_tree(src, dst, &bytes);
	}
	if (held >= 0)
		close(held);	/* thaws */
	held = -1;
	if (rc)
		goto out;

	snprintf(m.tag, sizeof m.tag, "%s", tag);
	m.created = time(NULL);
	m.size = bytes;
	if ((rc = spec_hash(spec, m.hash)))
		goto out;
	for (int i = 0; i < spec->nsnap_inc; i++) {
		char *copy = strdup(spec->snap_inc[i]);

		if (!copy || juno_append(&m.inc, &m.ninc, copy)) {
			rc = -ENOMEM;
			goto out;
		}
	}
	stagefd = open(stage, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (stagefd < 0) {
		rc = -errno;
		goto out;
	}
	rc = manifest_write(stagefd, &m);
	close(stagefd);
	if (rc)
		goto out;
	if (syscall(SYS_renameat2, AT_FDCWD, stage, AT_FDCWD, final, RENAME_NOREPLACE) < 0) {
		rc = -errno;
		juno_seterr(rc == -EEXIST ? "snapshot '%s' of '%s' already exists" : "publish snapshot: %s",
			    rc == -EEXIST ? tag : strerror(errno), name);
		goto out;
	}
	stage_made = 0;
	if (size_out)
		*size_out = bytes;
out:
	if (held >= 0)
		close(held);
	if (stage_made)
		juno_rmtree(stage);	/* a partial copy never survives, whatever stopped it */
	if (lock >= 0)
		close(lock);
	manifest_free(&m);
	juno_spec_free(spec);
	return rc;
}

/* --- list and remove --- */

static int by_created(const void *a, const void *b)
{
	const struct manifest *x = a, *y = b;

	if (x->created != y->created)
		return x->created < y->created ? -1 : 1;
	return strcmp(x->tag, y->tag);
}

int juno_snapshot_list(const char *name, juno_snapshot_fn fn, void *ud)
{
	if (juno_broker_active())
		return juno_bc_snapshot_list(name, fn, ud);
	char data[PATHB], snaps[PB], dir[PB];
	struct manifest *all = NULL;
	size_t n = 0, cap = 0;
	struct dirent *e;
	DIR *d;
	int rc = cell_dirs(name, data, sizeof data);

	if (rc)
		return rc;
	snaps_dir(data, snaps, sizeof snaps, 0);
	if (!(d = opendir(snaps)))
		return 0;
	while ((e = readdir(d))) {
		struct manifest m;

		if (e->d_name[0] == '.' || !valid_tag(e->d_name))
			continue;
		snprintf(dir, sizeof dir, "%s/%s", snaps, e->d_name);
		if (manifest_read(dir, &m))
			continue;
		if (n == cap) {
			struct manifest *grown = realloc(all, (cap ? cap * 2 : 16) * sizeof *all);

			if (!grown) {
				manifest_free(&m);
				rc = -ENOMEM;
				break;
			}
			all = grown;
			cap = cap ? cap * 2 : 16;
		}
		all[n++] = m;
	}
	closedir(d);
	if (n > 1)
		qsort(all, n, sizeof *all, by_created);
	for (size_t i = 0; i < n; i++) {
		struct juno_snapshot_info info = { .created = all[i].created, .size = all[i].size,
			.include = (const char *const *)all[i].inc, .ninclude = all[i].ninc };

		snprintf(info.tag, sizeof info.tag, "%s", all[i].tag);
		snprintf(info.spec_hash, sizeof info.spec_hash, "%s", all[i].hash);
		if (!rc)
			fn(&info, ud);
		manifest_free(&all[i]);
	}
	free(all);
	return rc;
}

/* the name of a cell whose lower layers include the snapshots of cell (of its TAG when given) */
static int referrer(const char *cell, const char *tag, char *who, size_t wlen)
{
	char runtime[PATHB], data[PATHB], base[PB], prefix[PB], path[PB];
	struct dirent *e;
	size_t plen;
	DIR *d;
	int found = 0;

	if (juno_dirs(cell, runtime, data, sizeof runtime) < 0)
		return 0;
	snprintf(prefix, sizeof prefix, tag ? "%s/snapshots/%s/upper" : "%s/snapshots/%s", data, tag ? tag : "");
	plen = strlen(prefix);
	snprintf(base, sizeof base, "%s", data);
	*strrchr(base, '/') = 0;
	if (!(d = opendir(base)))
		return 0;
	while (!found && (e = readdir(d))) {
		juno_spec *sp = NULL;

		if (e->d_name[0] == '.' || !strcmp(e->d_name, cell) || !juno_valid_name(e->d_name))
			continue;
		snprintf(path, sizeof path, "%s/%s/spec", base, e->d_name);
		if (juno_spec_load(path, &sp))
			continue;
		for (int i = 0; i < sp->nlayers && !found; i++) {
			if (!strncmp(sp->layers[i], prefix, plen) && (tag ? !sp->layers[i][plen] : 1)) {
				snprintf(who, wlen, "%s", e->d_name);
				found = 1;
			}
		}
		juno_spec_free(sp);
	}
	closedir(d);
	return found;
}

int juno_snapshot_busy(const char *name)
{
	char who[260];

	if (!referrer(name, NULL, who, sizeof who))
		return 0;
	juno_seterr("snapshots of '%s' are the lower layer of cell '%s'; remove '%s' first", name, who, who);
	return 1;
}

int juno_snapshot_remove(const char *name, const char *tag)
{
	if (juno_broker_active())
		return juno_bc_snapshot_rm(name, tag);
	char data[PATHB], snaps[PB], dir[PB], who[260];
	struct manifest m;
	int rc, lock;

	if ((rc = check_tag(tag)) || (rc = cell_dirs(name, data, sizeof data)))
		return rc;
	snaps_dir(data, snaps, sizeof snaps, 0);
	if (access(snaps, F_OK) < 0) {
		juno_seterr("no snapshot '%s' of '%s'", tag, name);
		return -ENOENT;
	}
	if ((rc = snaps_lock(snaps, &lock)))
		return rc;
	if ((rc = find_snapshot(data, tag, dir, sizeof dir, &m)))
		goto out;
	manifest_free(&m);
	if (referrer(name, tag, who, sizeof who)) {
		juno_seterr("snapshot '%s' of '%s' is the lower layer of cell '%s'; remove '%s' first", tag, name, who, who);
		rc = -EBUSY;
		goto out;
	}
	rc = juno_rmtree(dir);
out:
	close(lock);
	return rc;
}

/* --- restore --- */

struct swap { char live[PB], stage[PB], old[PB]; int moved, placed; };

static void swap_undo(struct swap *sw, int n)
{
	for (int i = n - 1; i >= 0; i--) {
		if (sw[i].placed)
			rename(sw[i].live, sw[i].stage);
		if (sw[i].moved)
			rename(sw[i].old, sw[i].live);
		sw[i].placed = sw[i].moved = 0;
	}
}

int juno_restore(const char *name, const char *tag)
{
	if (juno_broker_active())
		return juno_bc_restore(name, tag);
	char data[PATHB], snaps[PB], dir[PB], src[PB], upper[PB], work[PB];
	struct manifest m = { 0 };
	juno_spec *spec = NULL;
	struct swap *sw = NULL;
	int rc, lock = -1, n = 0, pid = (int)getpid(), swapped = 0;

	if ((rc = check_tag(tag)) || (rc = cell_dirs(name, data, sizeof data)))
		return rc;
	if (juno_cell_running(name)) {
		juno_seterr("cell '%s' is running; stop it before restoring", name);
		return -ENOTEMPTY;
	}
	if ((rc = load_cell_spec(data, &spec)) || (rc = upper_of(spec, data, name, upper, sizeof upper)))
		goto out;
	snaps_dir(data, snaps, sizeof snaps, 0);
	if (access(snaps, F_OK) < 0) {
		juno_seterr("no snapshot '%s' of '%s'", tag, name);
		rc = -ENOENT;
		goto out;
	}
	if ((rc = snaps_lock(snaps, &lock)) || (rc = find_snapshot(data, tag, dir, sizeof dir, &m)))
		goto out;
	sw = calloc(m.ninc + 1, sizeof *sw);
	if (!sw) {
		rc = -ENOMEM;
		goto out;
	}
	snprintf(sw[0].live, sizeof sw[0].live, "%s", upper);
	snprintf(src, sizeof src, "%s/upper", dir);
	snprintf(sw[0].stage, sizeof sw[0].stage, "%s.restore-%d", upper, pid);
	snprintf(sw[0].old, sizeof sw[0].old, "%s.old-%d", upper, pid);
	n = 1;
	if ((rc = copy_tree(src, sw[0].stage, NULL)))
		goto out;
	for (int i = 0; i < m.ninc; i++) {
		const struct juno_mount *mnt = rw_bind(spec, m.inc[i]);
		struct swap *s = &sw[i + 1];

		if (!mnt) {
			juno_seterr("the spec of '%s' no longer has a read-write bind at %s, which snapshot '%s' holds", name, m.inc[i], tag);
			rc = -EINVAL;
			goto out;
		}
		snprintf(s->live, sizeof s->live, "%s", mnt->src);
		snprintf(s->stage, sizeof s->stage, "%s.restore-%d", mnt->src, pid);
		snprintf(s->old, sizeof s->old, "%s.old-%d", mnt->src, pid);
		snprintf(src, sizeof src, "%s/inc/%d", dir, i);
		n = i + 2;
		if ((rc = copy_tree(src, s->stage, NULL)))
			goto out;
	}
	for (int i = 0; i < n; i++) {
		if (rename(sw[i].live, sw[i].old) == 0) {
			sw[i].moved = 1;
		} else if (errno != ENOENT) {
			rc = -errno;
			juno_seterr("replace %s: %s (its parent directory must be writable and it must not be a mount point)", sw[i].live, strerror(errno));
			swap_undo(sw, i);
			goto out;
		}
		if (rename(sw[i].stage, sw[i].live) < 0) {
			rc = -errno;
			juno_seterr("replace %s: %s", sw[i].live, strerror(errno));
			swap_undo(sw, i + 1);
			goto out;
		}
		sw[i].placed = 1;
	}
	swapped = 1;
	for (int i = 0; i < n; i++) {
		if (sw[i].moved)
			juno_rmtree(sw[i].old);
	}
	snprintf(work, sizeof work, "%s.work", upper);	/* belongs to the upper it was made for */
	juno_rmtree(work);
out:
	for (int i = 0; sw && i < n; i++) {
		if (!swapped && !sw[i].placed)
			juno_rmtree(sw[i].stage);
	}
	if (lock >= 0)
		close(lock);
	free(sw);
	manifest_free(&m);
	juno_spec_free(spec);
	return rc;
}

/* --- fork --- */

static int snap_inc_dirs(const char *newdata, int count)
{
	char path[PB];

	snprintf(path, sizeof path, "%s/inc", newdata);
	return count && mkdir(path, 0700) < 0 ? -errno : 0;
}

int juno_fork(const char *name, const char *tag, const char *newname, int detach,
	int (*adjust)(juno_spec *, int *detach, void *), void *ud)
{
	if (juno_broker_active())
		return juno_bc_fork(name, tag, newname, detach, adjust, ud);
	char data[PATHB], ndata[PATHB], nrt[PATHB], dir[PB], snaps[PB], path[PB], key[64];
	struct manifest m = { 0 };
	juno_spec *spec = NULL;
	char **layers;
	int rc, nlayers, lock = -1, made = 0;

	if ((rc = check_tag(tag)) || (rc = cell_dirs(name, data, sizeof data)))
		return rc;
	if (!juno_valid_name(newname) || juno_dirs(newname, nrt, ndata, sizeof nrt) < 0) {
		juno_seterr("bad cell name '%s'", newname ? newname : "");
		return -EINVAL;
	}
	if (!strcmp(name, newname)) {
		juno_seterr("a fork needs a name of its own");
		return -EINVAL;
	}
	snaps_dir(data, snaps, sizeof snaps, 0);
	if (access(snaps, F_OK) < 0) {
		juno_seterr("no snapshot '%s' of '%s'", tag, name);
		return -ENOENT;
	}
	if ((rc = snaps_lock(snaps, &lock)) || (rc = find_snapshot(data, tag, dir, sizeof dir, &m)))
		goto out;
	if ((rc = load_cell_spec(data, &spec)))
		goto out;
	if (adjust && (rc = adjust(spec, &detach, ud)))
		goto out;
	if (spec->parent) {	/* only a sibling under the same delegating cell stays its child */
		size_t pl = strlen(spec->parent);

		if (strncmp(newname, spec->parent, pl) || newname[pl] != '.') {
			free(spec->parent);
			spec->parent = NULL;
		}
		if (spec->policy)	/* its own state directory is where the fork's upper and copies live */
			juno_policy_add_root(spec->policy, ndata);
	}
	if (spec->root_kind != JUNO_ROOT_OVERLAY && spec->root_kind != JUNO_ROOT_IMAGE) {
		juno_seterr("a fork needs an overlay or image root");
		rc = -EINVAL;
		goto out;
	}

	/* the snapshot sits on top of the original lowers; the fork's own upper starts empty */
	layers = spec->layers;
	nlayers = spec->nlayers;
	spec->layers = NULL;
	spec->nlayers = 0;
	snprintf(path, sizeof path, "%s/upper", dir);
	rc = juno_spec_add_layer(spec, path);
	for (int i = 0; !rc && i < nlayers; i++)
		rc = juno_spec_add_layer(spec, layers[i]);
	for (int i = 0; i < nlayers; i++)
		free(layers[i]);
	free(layers);
	if (rc)
		goto out;
	snprintf(path, sizeof path, "%s/upper", ndata);
	if (spec->root_kind == JUNO_ROOT_IMAGE) {	/* the fork's supervisor puts the upper there */
		free(spec->root_path);
		spec->root_path = NULL;
	} else if ((rc = juno_spec_set_root(spec, JUNO_ROOT_OVERLAY, path))) {
		goto out;
	}
	for (int i = 0; i < m.ninc; i++) {
		struct juno_mount *mnt = rw_bind(spec, m.inc[i]);

		if (!mnt) {
			juno_seterr("the spec of '%s' no longer has a read-write bind at %s, which snapshot '%s' holds", name, m.inc[i], tag);
			rc = -EINVAL;
			goto out;
		}
		snprintf(path, sizeof path, "%s/inc/%d", ndata, i);
		free(mnt->src);
		mnt->src = strdup(path);
		if (!mnt->src) {
			rc = -ENOMEM;
			goto out;
		}
	}

	/* NEW's data dir is ours alone from here: created exclusively, removed again on any failure */
	snprintf(path, sizeof path, "%s", ndata);
	*strrchr(path, '/') = 0;
	if ((rc = juno_mkdir_secure(path, 1)))
		goto out;
	if (mkdir(ndata, 0700) < 0) {
		rc = -errno;
		juno_seterr(errno == EEXIST ? "cell '%s' already exists" : "create %s: %s", errno == EEXIST ? newname : ndata, strerror(errno));
		goto out;
	}
	made = 1;
	if ((rc = snap_inc_dirs(ndata, m.ninc)))
		goto out;
	/* the policy judges the new paths before any byte is copied: writable-root, max-cells */
	rc = juno_policy_verify(spec, newname, NULL, key, sizeof key);
	if (rc)
		goto out;
	for (int i = 0; i < m.ninc; i++) {
		snprintf(path, sizeof path, "%s/inc/%d", dir, i);
		if ((rc = copy_tree(path, rw_bind(spec, m.inc[i])->src, NULL)))
			goto out;
	}
	close(lock);
	lock = -1;
	rc = juno_run_named(spec, newname, detach);
	if (rc < 0)
		goto out;
	made = 0;
out:
	if (made)
		juno_rmtree(ndata);
	if (lock >= 0)
		close(lock);
	manifest_free(&m);
	juno_spec_free(spec);
	return rc;
}
