/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Local image store: docker-save tars, OCI layouts and plain rootfs tars imported into
 * content-addressed read-only layer dirs plus one names/NAME.json per image. */
#include "internal.h"
#include "image.h"
#include "json.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/openat2.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define META_MAX (4 << 20)
#define NAME_MAX_LEN 128
#define STORE_LEN (PATH_MAX - 512)

/* ---- sha256 (FIPS 180-4) ---- */
struct sha256 { uint32_t h[8]; uint64_t n; unsigned char buf[64]; };

static const uint32_t K[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha_block(struct sha256 *s, const unsigned char *p)
{
	uint32_t w[64], a, b, c, d, e, f, g, h;

	for (int i = 0; i < 16; i++)
		w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
	for (int i = 16; i < 64; i++)
		w[i] = w[i - 16] + (ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 7] +
		       (ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10));
	a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3]; e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
	for (int i = 0; i < 64; i++) {
		uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
		uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));

		h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
	}
	s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d; s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static void sha_init(struct sha256 *s)
{
	static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
					0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

	memcpy(s->h, iv, sizeof iv);
	s->n = 0;
}

static void sha_update(struct sha256 *s, const void *data, size_t len)
{
	const unsigned char *p = data;

	while (len) {
		size_t off = s->n % 64, take = 64 - off < len ? 64 - off : len;

		memcpy(s->buf + off, p, take);
		s->n += take;
		p += take;
		len -= take;
		if (s->n % 64 == 0)
			sha_block(s, s->buf);
	}
}

static void sha_hex(struct sha256 *s, char hex[65])
{
	uint64_t bits = s->n * 8;
	unsigned char pad = 0x80, len[8];

	sha_update(s, &pad, 1);
	pad = 0;
	while (s->n % 64 != 56)
		sha_update(s, &pad, 1);
	for (int i = 0; i < 8; i++)
		len[i] = bits >> (56 - 8 * i);
	sha_update(s, len, 8);
	for (int i = 0; i < 8; i++)
		snprintf(hex + 8 * i, 9, "%08x", s->h[i]);
}

/* sha256 of fd from offset 0; leaves fd rewound */
static int sha_fd(int fd, char hex[65])
{
	struct sha256 s;
	char buf[65536];
	ssize_t n;

	sha_init(&s);
	if (lseek(fd, 0, SEEK_SET) < 0)
		return -errno;
	while ((n = read(fd, buf, sizeof buf)) > 0)
		sha_update(&s, buf, n);
	if (n < 0)
		return -errno;
	sha_hex(&s, hex);
	return lseek(fd, 0, SEEK_SET) < 0 ? -errno : 0;
}

/* ---- store paths ---- */
static int store_dir(char *out, size_t len)
{
	const char *env;
	int n;

	if ((env = getenv("JUNO_DATA_DIR")) && *env)
		n = snprintf(out, len, "%s/.images", env);
	else if ((env = getenv("XDG_DATA_HOME")) && *env)
		n = snprintf(out, len, "%s/juno/.images", env);
	else if ((env = getenv("HOME")) && *env)
		n = snprintf(out, len, "%s/.local/share/juno/.images", env);
	else
		return -ENOENT;
	return n < 0 || (size_t)n >= len ? -ENAMETOOLONG : 0;
}

static int mkdirs(const char *path)
{
	char tmp[PATH_MAX];

	if (snprintf(tmp, sizeof tmp, "%s", path) >= (int)sizeof tmp)
		return -ENAMETOOLONG;
	for (char *p = tmp + 1; *p; p++) {
		if (*p != '/')
			continue;
		*p = 0;
		if (mkdir(tmp, 0700) < 0 && errno != EEXIST)
			return -errno;
		*p = '/';
	}
	return mkdir(tmp, 0700) < 0 && errno != EEXIST ? -errno : 0;
}

/* store opened, subdirs made, exclusive lock held on .lock; returns lock fd */
static int store_open(char *dir, size_t len)
{
	char p[PATH_MAX];
	int rc, fd;

	if ((rc = store_dir(dir, len)))
		return rc;
	snprintf(p, sizeof p, "%s/layers", dir);
	if ((rc = mkdirs(p)))
		return rc;
	snprintf(p, sizeof p, "%s/names", dir);
	if ((rc = mkdirs(p)))
		return rc;
	snprintf(p, sizeof p, "%s/.lock", dir);
	fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;
	if (flock(fd, LOCK_EX) < 0) {
		rc = -errno;
		close(fd);
		return rc;
	}
	return fd;
}

int juno_image_name_ok(const char *name)
{
	size_t n = strlen(name);

	if (!n || n > NAME_MAX_LEN || !isalnum((unsigned char)name[0]) || strstr(name, ".."))
		return 0;
	for (const char *p = name; *p; p++)
		if (!isalnum((unsigned char)*p) && !strchr("._:-", *p))
			return 0;
	return 1;
}

static int hex64_ok(const char *h)
{
	if (strlen(h) != 64)
		return 0;
	for (; *h; h++)
		if (!isdigit((unsigned char)*h) && !(*h >= 'a' && *h <= 'f'))
			return 0;
	return 1;
}

/* ---- reading the source ---- */
static int open_in(int root, const char *path)
{
	struct open_how how = { .flags = O_RDONLY | O_CLOEXEC,
				.resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV };
	int fd = syscall(SYS_openat2, root, path, &how, sizeof how);
	struct stat st;

	if (fd < 0)
		return -errno;
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
		close(fd);
		return -EINVAL;
	}
	return fd;
}

static int read_json_fd(int fd, struct json **out, char *err, size_t errlen)
{
	struct json_limits lim = { .depth = 32, .size = META_MAX, .nodes = 200000 };
	char *buf = malloc(META_MAX + 1);
	size_t len = 0;
	ssize_t n;
	int rc;

	if (!buf)
		return -ENOMEM;
	while (len < META_MAX + 1 && (n = read(fd, buf + len, META_MAX + 1 - len)) > 0)
		len += n;
	if (len > META_MAX) {
		free(buf);
		snprintf(err, errlen, "metadata larger than %d bytes", META_MAX);
		return -E2BIG;
	}
	rc = json_parse(buf, len, &lim, out, err, errlen);
	free(buf);
	return rc;
}

static const char *compression(int fd)
{
	unsigned char m[6] = { 0 };
	ssize_t n = pread(fd, m, sizeof m, 0);

	if (n >= 2 && m[0] == 0x1f && m[1] == 0x8b)
		return "gzip";
	if (n >= 6 && !memcmp(m, "\xfd" "7zXZ\0", 6))
		return "xz";
	if (n >= 4 && !memcmp(m, "\x28\xb5\x2f\xfd", 4))
		return "zstd";
	return NULL;
}

static void drop_unused(const char *store, const char *layer);

/* ---- import ---- */
struct import {
	char store[STORE_LEN];
	int src;			/* dir fd of the docker/OCI layout */
	char *stage;			/* outer tar unpacked here */
	char **layers; int nlayers;	/* sha256-HEX, bottom first */
	char digest[72];
	struct json *config;
	const char *format;
};

static int fail(int rc, const char *fmt, const char *a, const char *b)
{
	juno_seterr(fmt, a, b);
	return rc;
}

/* sha256 of the uncompressed layer (its diff_id); leaves fd rewound */
static int diff_id(int fd, char hex[65])
{
	const char *comp = compression(fd);
	struct sha256 s;
	char buf[65536];
	ssize_t n;
	int p[2], st, rc = 0;
	pid_t pid;

	if (!comp)
		return sha_fd(fd, hex);
	if (lseek(fd, 0, SEEK_SET) < 0 || pipe2(p, O_CLOEXEC) < 0)
		return -errno;
	if ((pid = fork()) < 0) {
		rc = -errno;
		close(p[0]);
		close(p[1]);
		return rc;
	}
	if (pid == 0) {
		if (dup2(fd, 0) < 0 || dup2(p[1], 1) < 0)
			_exit(126);
		if (syscall(SYS_close_range, 3U, ~0U, 0U) < 0)
			for (int i = 3; i < 1024; i++)
				close(i);
		execlp(comp, comp, "-dc", (char *)NULL);
		_exit(127);
	}
	close(p[1]);
	sha_init(&s);
	while ((n = read(p[0], buf, sizeof buf)) > 0)
		sha_update(&s, buf, n);
	if (n < 0)
		rc = -errno;
	close(p[0]);
	while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
		;
	if (!rc && (!WIFEXITED(st) || WEXITSTATUS(st)))
		rc = WIFEXITED(st) && WEXITSTATUS(st) == 127 ? -ENOENT : -EIO;
	if (rc)
		return fail(rc, "%s -dc: %s", comp, rc == -ENOENT ? "not found on this host" : "corrupt or truncated layer");
	sha_hex(&s, hex);
	return lseek(fd, 0, SEEK_SET) < 0 ? -errno : 0;
}

/* extract blob fd as layer key HEX (its diff_id) unless present; read-only once in place */
static int add_layer(struct import *im, int fd, const char *hex)
{
	char dst[PATH_MAX], tmp[PATH_MAX], err[256] = "";
	int dfd, rc;

	snprintf(dst, sizeof dst, "%s/layers/sha256-%s", im->store, hex);
	if (access(dst, F_OK)) {
		snprintf(tmp, sizeof tmp, "%s/layers/.tmp-%.12s-XXXXXX", im->store, hex);
		if (!mkdtemp(tmp))
			return fail(-errno, "mkdtemp %s: %s", tmp, strerror(errno));
		dfd = open(tmp, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		rc = dfd < 0 ? -errno : juno_tar_extract(fd, dfd, compression(fd), err, sizeof err);
		if (dfd >= 0)
			close(dfd);
		if (!rc && chmod(tmp, 0555) < 0)
			rc = -errno;
		if (!rc && rename(tmp, dst) < 0 && errno != EEXIST && errno != ENOTEMPTY)
			rc = -errno;
		if (!access(tmp, F_OK))
			juno_rmtree(tmp);
		if (rc)
			return fail(rc, "layer sha256:%s: %s", hex, err[0] ? err : strerror(-rc));
	}
	for (int i = 0; i < im->nlayers; i++)
		if (!strcmp(im->layers[i] + 7, hex))
			return 0;	/* the same layer twice: overlay takes it once */
	char *key = malloc(72);

	if (!key)
		return -ENOMEM;
	snprintf(key, 72, "sha256-%s", hex);
	return juno_append(&im->layers, &im->nlayers, key);
}

/* open "sha256:HEX" under blobs/ and check the bytes match */
static int open_blob(struct import *im, const char *digest, char hex[65])
{
	char path[100], got[65];
	int fd, rc;

	if (!digest || strncmp(digest, "sha256:", 7) || !hex64_ok(digest + 7))
		return fail(-EINVAL, "unsupported digest %s%s", digest ? digest : "(none)", "");
	snprintf(path, sizeof path, "blobs/sha256/%s", digest + 7);
	if ((fd = open_in(im->src, path)) < 0)
		return fail(fd, "missing blob %s%s", digest, "");
	if ((rc = sha_fd(fd, got))) {
		close(fd);
		return fail(rc, "read %s: %s", path, strerror(-rc));
	}
	if (strcmp(got, digest + 7)) {
		close(fd);
		return fail(-EBADMSG, "digest mismatch for %s (content is sha256:%s)", digest, got);
	}
	memcpy(hex, got, 65);
	return fd;
}

static int blob_json(struct import *im, const char *digest, struct json **out)
{
	char hex[65], err[200] = "";
	int fd = open_blob(im, digest, hex), rc;

	if (fd < 0)
		return fd;
	rc = read_json_fd(fd, out, err, sizeof err);
	close(fd);
	return rc ? fail(rc, "%s: %s", digest, err) : 0;
}

static const char *host_arch(void)
{
	struct utsname u;
	static char arch[16];

	uname(&u);
	snprintf(arch, sizeof arch, "%.15s", !strcmp(u.machine, "x86_64") ? "amd64" : !strcmp(u.machine, "aarch64") ? "arm64" : u.machine);
	return arch;
}

static int import_oci(struct import *im)
{
	struct json *idx = NULL, *man = NULL;
	const struct json *m, *pick = NULL, *ms;
	char err[200] = "";
	int fd, rc, depth = 0;

	im->format = "oci";
	if ((fd = open_in(im->src, "index.json")) < 0)
		return fail(fd, "index.json: %s%s", strerror(-fd), "");
	rc = read_json_fd(fd, &idx, err, sizeof err);
	close(fd);
	if (rc)
		return fail(rc, "index.json: %s%s", err, "");
again:
	ms = json_get(idx, "manifests");
	if (!ms || ms->type != JSON_ARR || !ms->child) {
		rc = fail(-EINVAL, "no manifests in index%s%s", "", "");
		goto out;
	}
	for (m = ms->child; m; m = m->next) {
		const struct json *pl = json_get(m, "platform");
		const char *a = pl ? json_get_str(pl, "architecture") : NULL;

		if (!pick || (a && !strcmp(a, host_arch()) && !(json_get(pick, "platform") &&
		    json_get_str(json_get(pick, "platform"), "architecture") &&
		    !strcmp(json_get_str(json_get(pick, "platform"), "architecture"), host_arch()))))
			pick = m;
	}
	const char *mt = json_get_str(pick, "mediaType");

	if ((rc = blob_json(im, json_get_str(pick, "digest"), &man)))
		goto out;
	if ((mt && strstr(mt, "index")) || (json_get(man, "manifests") && !json_get(man, "layers"))) {
		if (++depth > 4) {
			rc = fail(-ELOOP, "nested indexes too deep%s%s", "", "");
			goto out;
		}
		json_free(idx);
		idx = man;
		man = NULL;
		pick = NULL;
		goto again;
	}
	const struct json *cfg = json_get(man, "config"), *ls = json_get(man, "layers");

	if (!cfg || (rc = blob_json(im, json_get_str(cfg, "digest"), &im->config)))
		goto out;
	snprintf(im->digest, sizeof im->digest, "%s", json_get_str(cfg, "digest"));
	if (!ls || ls->type != JSON_ARR) {
		rc = fail(-EINVAL, "manifest has no layers%s%s", "", "");
		goto out;
	}
	const struct json *diffs = json_get(json_get(im->config, "rootfs"), "diff_ids");
	const struct json *d = diffs && diffs->type == JSON_ARR ? diffs->child : NULL;

	for (const struct json *l = ls->child; l; l = l->next, d = d ? d->next : NULL) {
		char hex[65], diff[65];
		const char *want = d && d->type == JSON_STR ? d->s : NULL;

		if ((fd = open_blob(im, json_get_str(l, "digest"), hex)) < 0) {
			rc = fd;
			goto out;
		}
		if ((rc = diff_id(fd, diff))) {
			close(fd);
			goto out;
		}
		if (!want || strncmp(want, "sha256:", 7) || strcmp(want + 7, diff)) {
			close(fd);
			rc = fail(-EBADMSG, "layer %s: uncompressed content is sha256:%s, not the config's diff_id",
				  json_get_str(l, "digest"), diff);
			goto out;
		}
		rc = add_layer(im, fd, diff);
		close(fd);
		if (rc)
			goto out;
	}
	rc = 0;
out:
	json_free(idx);
	json_free(man);
	return rc;
}

static int path_ok(const char *p)
{
	return p && *p && *p != '/' && !strstr(p, "..");
}

static int import_docker(struct import *im)
{
	struct json *man = NULL;
	const struct json *m, *ls, *diffs = NULL, *d = NULL;
	char err[200] = "", hex[65];
	const char *cfgpath;
	int fd, rc;

	im->format = "docker";
	if ((fd = open_in(im->src, "manifest.json")) < 0)
		return fail(fd, "manifest.json: %s%s", strerror(-fd), "");
	rc = read_json_fd(fd, &man, err, sizeof err);
	close(fd);
	if (rc)
		return fail(rc, "manifest.json: %s%s", err, "");
	m = man->type == JSON_ARR ? man->child : NULL;
	cfgpath = m ? json_get_str(m, "Config") : NULL;
	ls = m ? json_get(m, "Layers") : NULL;
	if (!path_ok(cfgpath) || !ls || ls->type != JSON_ARR) {
		rc = fail(-EINVAL, "manifest.json: no Config/Layers%s%s", "", "");
		goto out;
	}
	if ((fd = open_in(im->src, cfgpath)) < 0) {
		rc = fail(fd, "config %s: %s", cfgpath, strerror(-fd));
		goto out;
	}
	if (!(rc = sha_fd(fd, hex)))
		rc = read_json_fd(fd, &im->config, err, sizeof err);
	close(fd);
	if (rc) {
		rc = fail(rc, "config %s: %s", cfgpath, err[0] ? err : strerror(-rc));
		goto out;
	}
	/* the config is named by its digest: HEX.json or blobs/sha256/HEX */
	const char *base = strrchr(cfgpath, '/') ? strrchr(cfgpath, '/') + 1 : cfgpath;

	if (strncmp(base, hex, 64) || (base[64] && strcmp(base + 64, ".json"))) {
		rc = fail(-EBADMSG, "config digest mismatch: %s is sha256:%s", cfgpath, hex);
		goto out;
	}
	snprintf(im->digest, sizeof im->digest, "sha256:%s", hex);
	if ((d = json_get(im->config, "rootfs")))
		diffs = json_get(d, "diff_ids");
	d = diffs && diffs->type == JSON_ARR ? diffs->child : NULL;
	for (const struct json *l = ls->child; l; l = l->next, d = d ? d->next : NULL) {
		const char *lp = l->type == JSON_STR ? l->s : NULL, *want = d && d->type == JSON_STR ? d->s : NULL;

		if (!path_ok(lp)) {
			rc = fail(-EINVAL, "bad layer path%s%s", "", "");
			goto out;
		}
		if ((fd = open_in(im->src, lp)) < 0) {
			rc = fail(fd, "layer %s: %s", lp, strerror(-fd));
			goto out;
		}
		if ((rc = sha_fd(fd, hex))) {
			close(fd);
			goto out;
		}
		/* blob names must match their bytes; every layer, uncompressed, must match the config's diff_id */
		const char *lb = strrchr(lp, '/') ? strrchr(lp, '/') + 1 : lp;
		char diff[65];

		if (!strncmp(lp, "blobs/sha256/", 13) && strcmp(lb, hex)) {
			close(fd);
			rc = fail(-EBADMSG, "layer digest mismatch: %s is sha256:%s", lp, hex);
			goto out;
		}
		if ((rc = diff_id(fd, diff))) {
			close(fd);
			goto out;
		}
		if (!want || strncmp(want, "sha256:", 7) || strcmp(want + 7, diff)) {
			close(fd);
			rc = fail(-EBADMSG, "layer diff_id mismatch: %s is sha256:%s uncompressed", lp, diff);
			goto out;
		}
		rc = add_layer(im, fd, diff);
		close(fd);
		if (rc)
			goto out;
	}
	if (d) {
		rc = fail(-EINVAL, "config lists more diff_ids than manifest layers%s%s", "", "");
		goto out;
	}
out:
	json_free(man);
	return rc;
}

static void put_strarr(struct jbuf *b, const struct json *a)
{
	int first = 1;

	jb_raw(b, "[");
	for (const struct json *e = a && a->type == JSON_ARR ? a->child : NULL; e; e = e->next) {
		if (e->type != JSON_STR)
			continue;
		jb_raw(b, first ? "" : ",");
		jb_str(b, e->s, e->len);
		first = 0;
	}
	jb_raw(b, "]");
}

static void put_str(struct jbuf *b, const char *key, const char *val)
{
	jb_raw(b, ",\"");
	jb_raw(b, key);
	jb_raw(b, "\":");
	jb_str(b, val ? val : "", strlen(val ? val : ""));
}

static int write_name(struct import *im, const char *name)
{
	const struct json *c = im->config ? json_get(im->config, "config") : NULL;
	struct jbuf b = { 0 };
	char path[PATH_MAX], tmp[PATH_MAX];
	int fd, rc = 0;

	jb_raw(&b, "{\"name\":");
	jb_str(&b, name, strlen(name));
	put_str(&b, "format", im->format);
	put_str(&b, "digest", im->digest);
	jb_raw(&b, ",\"layers\":[");
	for (int i = 0; i < im->nlayers; i++) {
		jb_raw(&b, i ? "," : "");
		jb_str(&b, im->layers[i], strlen(im->layers[i]));
	}
	jb_raw(&b, "],\"env\":");
	put_strarr(&b, c ? json_get(c, "Env") : NULL);
	put_str(&b, "cwd", c ? json_get_str(c, "WorkingDir") : NULL);
	jb_raw(&b, ",\"entrypoint\":");
	put_strarr(&b, c ? json_get(c, "Entrypoint") : NULL);
	jb_raw(&b, ",\"cmd\":");
	put_strarr(&b, c ? json_get(c, "Cmd") : NULL);
	put_str(&b, "user", c ? json_get_str(c, "User") : NULL);
	jb_raw(&b, "}\n");
	if (b.err) {
		jb_free(&b);
		return -ENOMEM;
	}
	snprintf(path, sizeof path, "%s/names/%s.json", im->store, name);
	snprintf(tmp, sizeof tmp, "%s/names/.%s.tmp", im->store, name);
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
	if (fd < 0 || write(fd, b.p, b.len) != (ssize_t)b.len || fsync(fd) < 0)
		rc = -errno ?: -EIO;
	if (fd >= 0)
		close(fd);
	if (!rc && rename(tmp, path) < 0)
		rc = -errno;
	if (rc) {
		unlink(tmp);
		juno_seterr("write %s: %s", path, strerror(-rc));
	}
	jb_free(&b);
	return rc;
}

static int unpack_outer(struct import *im, int fd)
{
	const char *t = getenv("TMPDIR");
	char err[256] = "";
	int rc;

	if (asprintf(&im->stage, "%s/juno-import-XXXXXX", t && *t ? t : "/tmp") < 0)
		return -ENOMEM;
	if (!mkdtemp(im->stage))
		return fail(-errno, "mkdtemp %s: %s", im->stage, strerror(errno));
	if ((im->src = open(im->stage, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0)
		return -errno;
	rc = juno_tar_extract(fd, im->src, compression(fd), err, sizeof err);
	return rc ? fail(rc, "unpack: %s%s", err, "") : 0;
}

static int has(int dirfd, const char *f)
{
	return !faccessat(dirfd, f, F_OK, AT_SYMLINK_NOFOLLOW);
}

/* does the tar on fd hold manifest.json / index.json at its top? (uncompressed only) */
static int tar_is_layout(int fd)
{
	char h[512];
	off_t off = 0;

	for (int n = 0; n < 4096 && pread(fd, h, 512, off) == 512 && h[0]; n++) {
		char nm[101];
		long long sz;

		memcpy(nm, h, 100);
		nm[100] = 0;
		const char *p = !strncmp(nm, "./", 2) ? nm + 2 : nm;

		if (!strcmp(p, "manifest.json") || !strcmp(p, "index.json") || !strcmp(p, "oci-layout"))
			return 1;
		h[135] = 0;
		sz = strtoll(h + 124, NULL, 8);
		if (sz < 0)
			return 0;
		off += 512 + (sz + 511) / 512 * 512;
	}
	return 0;
}

int juno_image_import(const char *path, const char *name, char *digest, size_t digestlen)
{
	struct import im = { .src = -1 };
	struct stat st;
	int lock, fd = -1, rc;

	juno_seterr("%s", "");
	if (!juno_image_name_ok(name))
		return fail(-EINVAL, "bad image name '%s'%s", name, " (letters, digits, . _ : -)");
	if ((lock = store_open(im.store, sizeof im.store)) < 0)
		return fail(lock, "image store: %s%s", strerror(-lock), "");
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0 || fstat(fd, &st) < 0) {
		rc = fail(-errno, "%s: %s", path, strerror(errno));
		goto out;
	}
	if (S_ISDIR(st.st_mode)) {
		im.src = fd;
		fd = -1;
	} else if (!S_ISREG(st.st_mode)) {
		rc = fail(-EINVAL, "%s: not a file or directory%s", path, "");
		goto out;
	} else if (!compression(fd) && tar_is_layout(fd)) {
		if ((rc = unpack_outer(&im, fd)))
			goto out;
	} else {
		char hex[65];

		char diff[65];

		im.format = "rootfs";
		if ((rc = sha_fd(fd, hex)) || (rc = diff_id(fd, diff)) || (rc = add_layer(&im, fd, diff)))
			goto out;
		snprintf(im.digest, sizeof im.digest, "sha256:%s", hex);
	}
	if (im.format)
		rc = 0;
	else if (has(im.src, "index.json"))
		rc = import_oci(&im);
	else if (has(im.src, "manifest.json"))
		rc = import_docker(&im);
	else
		rc = fail(-EINVAL, "%s: no manifest.json or index.json%s", path, "");
	if (!rc)
		rc = write_name(&im, name);
	if (!rc && digest)
		snprintf(digest, digestlen, "%s", im.digest);
	for (int i = 0; rc && i < im.nlayers; i++)
		drop_unused(im.store, im.layers[i]);
out:
	if (fd >= 0)
		close(fd);
	if (im.stage) {
		if (im.src >= 0)
			close(im.src);
		im.src = -1;
		juno_rmtree(im.stage);
		free(im.stage);
	}
	if (im.src >= 0)
		close(im.src);
	for (int i = 0; i < im.nlayers; i++)
		free(im.layers[i]);
	free(im.layers);
	json_free(im.config);
	close(lock);
	return rc;
}

/* ---- reading names ---- */
static int load_name(const char *store, const char *name, struct json **out)
{
	char path[PATH_MAX], err[200] = "";
	int fd, rc;

	if (!juno_image_name_ok(name))
		return fail(-EINVAL, "bad image name '%s'%s", name, "");
	snprintf(path, sizeof path, "%s/names/%s.json", store, name);
	if ((fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) < 0)
		return fail(-errno, "image '%s': %s", name, errno == ENOENT ? "not found" : strerror(errno));
	rc = read_json_fd(fd, out, err, sizeof err);
	close(fd);
	return rc ? fail(rc, "%s: %s", path, err) : 0;
}

static int strarr(const struct json *a, char ***out, int *n)
{
	for (const struct json *e = a && a->type == JSON_ARR ? a->child : NULL; e; e = e->next) {
		char *s;

		if (e->type != JSON_STR)
			continue;
		if (!(s = strdup(e->s)) || juno_append(out, n, s))
			return -ENOMEM;
	}
	return 0;
}

void juno_image_free(struct juno_image *img)
{
	for (int i = 0; i < img->nlayers; i++)
		free(img->layers[i]);
	for (int i = 0; i < img->nenv; i++)
		free(img->env[i]);
	for (int i = 0; i < img->nargv; i++)
		free(img->argv[i]);
	free(img->layers);
	free(img->env);
	free(img->argv);
	free(img->cwd);
	free(img->user);
	memset(img, 0, sizeof *img);
}

int juno_image_resolve(const char *name, struct juno_image *out)
{
	char store[STORE_LEN];
	struct json *j = NULL;
	const struct json *ls;
	const char *s;
	int rc, n = 0;
	char **bottom = NULL;

	memset(out, 0, sizeof *out);
	if ((rc = store_dir(store, sizeof store)))
		return fail(rc, "image store: %s%s", strerror(-rc), "");
	if ((rc = load_name(store, name, &j)))
		return rc;
	ls = json_get(j, "layers");
	for (const struct json *l = ls && ls->type == JSON_ARR ? ls->child : NULL; l; l = l->next) {
		char *p;

		if (l->type != JSON_STR || strncmp(l->s, "sha256-", 7) || !hex64_ok(l->s + 7)) {
			rc = fail(-EINVAL, "image '%s': bad layer entry%s", name, "");
			goto out;
		}
		if (asprintf(&p, "%s/layers/%s", store, l->s) < 0 || juno_append(&bottom, &n, p)) {
			rc = -ENOMEM;
			goto out;
		}
		if (access(p, F_OK)) {
			rc = fail(-ENOENT, "image '%s': layer missing: %s", name, p);
			goto out;
		}
	}
	if (!n) {
		rc = fail(-EINVAL, "image '%s' has no layers%s", name, "");
		goto out;
	}
	for (int i = n - 1; i >= 0; i--) {
		if (juno_append(&out->layers, &out->nlayers, bottom[i])) {
			rc = -ENOMEM;
			goto out;
		}
		bottom[i] = NULL;
	}
	if ((rc = strarr(json_get(j, "env"), &out->env, &out->nenv)) ||
	    (rc = strarr(json_get(j, "entrypoint"), &out->argv, &out->nargv)) ||
	    (rc = strarr(json_get(j, "cmd"), &out->argv, &out->nargv)))
		goto out;
	if ((s = json_get_str(j, "cwd")) && *s && !(out->cwd = strdup(s)))
		rc = -ENOMEM;
	if ((s = json_get_str(j, "user")) && *s && !(out->user = strdup(s)))
		rc = -ENOMEM;
	snprintf(out->digest, sizeof out->digest, "%s", json_get_str(j, "digest") ? json_get_str(j, "digest") : "");
out:
	for (int i = 0; i < n; i++)
		free(bottom[i]);
	free(bottom);
	json_free(j);
	if (rc)
		juno_image_free(out);
	return rc;
}

/* ---- ls / inspect / rm ---- */
typedef int (*name_fn)(const char *store, const char *name, void *arg);

static int each_name(const char *store, name_fn fn, void *arg)
{
	char p[PATH_MAX];
	struct dirent **ents;
	int n, rc = 0;

	snprintf(p, sizeof p, "%s/names", store);
	n = scandir(p, &ents, NULL, alphasort);
	if (n < 0)
		return errno == ENOENT ? 0 : -errno;
	for (int i = 0; i < n; i++) {
		size_t l = strlen(ents[i]->d_name);

		if (!rc && ents[i]->d_name[0] != '.' && l > 5 && !strcmp(ents[i]->d_name + l - 5, ".json")) {
			ents[i]->d_name[l - 5] = 0;
			if (juno_image_name_ok(ents[i]->d_name))
				rc = fn(store, ents[i]->d_name, arg);
		}
		free(ents[i]);
	}
	free(ents);
	return rc;
}

struct ls_arg { FILE *out; int json, count; };

static int ls_one(const char *store, const char *name, void *arg)
{
	struct ls_arg *a = arg;
	struct json *j = NULL;
	const struct json *l;
	const char *d, *f;
	int nl = 0;

	if (load_name(store, name, &j))
		return 0;
	for (l = json_get(j, "layers") ? json_get(j, "layers")->child : NULL; l; l = l->next)
		nl++;
	d = json_get_str(j, "digest") ?: "";
	f = json_get_str(j, "format") ?: "";
	if (a->json) {
		struct jbuf b = { 0 };

		jb_raw(&b, a->count ? "," : "");
		jb_raw(&b, "{\"name\":");
		jb_str(&b, name, strlen(name));
		jb_raw(&b, ",\"digest\":");
		jb_str(&b, d, strlen(d));
		jb_raw(&b, ",\"format\":");
		jb_str(&b, f, strlen(f));
		jb_raw(&b, ",\"layers\":");
		jb_int(&b, nl);
		jb_raw(&b, "}");
		if (!b.err)
			fwrite(b.p, 1, b.len, a->out);
		jb_free(&b);
	} else {
		fprintf(a->out, "%-30s %-8s %-6d %.19s\n", name, f, nl, d);
	}
	a->count++;
	json_free(j);
	return 0;
}

int juno_image_list(int json, FILE *out)
{
	struct ls_arg a = { out, json, 0 };
	char store[STORE_LEN];
	int rc;

	if ((rc = store_dir(store, sizeof store)))
		return fail(rc, "image store: %s%s", strerror(-rc), "");
	if (json)
		fputs("{\"ok\":true,\"images\":[", out);
	else
		fprintf(out, "%-30s %-8s %-6s %s\n", "NAME", "FORMAT", "LAYERS", "DIGEST");
	rc = each_name(store, ls_one, &a);
	if (json)
		fputs("]}\n", out);
	return rc;
}

int juno_image_inspect(const char *name, FILE *out)
{
	char store[STORE_LEN], path[PATH_MAX], buf[4096];
	struct json *j = NULL;
	size_t n;
	FILE *f;
	int rc;

	if ((rc = store_dir(store, sizeof store)))
		return fail(rc, "image store: %s%s", strerror(-rc), "");
	if ((rc = load_name(store, name, &j)))
		return rc;
	json_free(j);
	snprintf(path, sizeof path, "%s/names/%s.json", store, name);
	if (!(f = fopen(path, "re")))
		return fail(-errno, "%s: %s", path, strerror(errno));
	while ((n = fread(buf, 1, sizeof buf, f)))
		fwrite(buf, 1, n, out);
	fclose(f);
	return 0;
}

struct use_arg { const char *layer; int used; };

static int uses(const char *store, const char *name, void *arg)
{
	struct use_arg *u = arg;
	struct json *j = NULL;

	if (load_name(store, name, &j))
		return 0;
	for (const struct json *l = json_get(j, "layers") ? json_get(j, "layers")->child : NULL; l; l = l->next)
		if (l->type == JSON_STR && !strcmp(l->s, u->layer))
			u->used = 1;
	json_free(j);
	return 0;
}

/* remove a layer no name refers to; store lock held */
static void drop_unused(const char *store, const char *layer)
{
	struct use_arg u = { layer, 0 };
	char path[PATH_MAX];

	if (strncmp(layer, "sha256-", 7) || !hex64_ok(layer + 7))
		return;
	each_name(store, uses, &u);
	if (u.used)
		return;
	snprintf(path, sizeof path, "%s/layers/%s", store, layer);
	chmod(path, 0700);
	juno_rmtree(path);
	snprintf(path, sizeof path, "%s/sqfs/%s.sqfs", store, layer);
	unlink(path);
}

int juno_image_sqfs_tool(void)
{
	const char *a = getenv("PATH");
	char p[PATH_MAX];

	for (a = a ? a : "/usr/bin:/bin"; *a; ) {
		const char *e = strchrnul(a, ':');

		if (e > a && snprintf(p, sizeof p, "%.*s/mksquashfs", (int)(e - a), a) < (int)sizeof p &&
		    !access(p, X_OK))
			return 1;
		a = *e ? e + 1 : e;
	}
	return 0;
}

int juno_image_sqfs(const char *layer, char *out, size_t len, int build)
{
	char store[STORE_LEN], tmp[PATH_MAX];
	const char *base = strrchr(layer, '/');
	int lock, st, rc;
	pid_t pid;

	base = base ? base + 1 : layer;
	if (strncmp(base, "sha256-", 7) || !hex64_ok(base + 7))
		return -EINVAL;
	if ((rc = store_dir(store, sizeof store)))
		return rc;
	if (snprintf(out, len, "%s/sqfs/%s.sqfs", store, base) >= (int)len)
		return -ENAMETOOLONG;
	if (!build || !access(out, R_OK))
		return 0;
	if ((lock = store_open(store, sizeof store)) < 0)
		return lock;
	snprintf(tmp, sizeof tmp, "%s/sqfs", store);
	if ((rc = mkdirs(tmp)) || !access(out, R_OK))
		goto done;
	snprintf(tmp, sizeof tmp, "%s.tmp", out);
	unlink(tmp);
	if ((pid = fork()) < 0) {
		rc = -errno;
		goto done;
	}
	if (!pid) {
		int null = open("/dev/null", O_WRONLY);

		if (null >= 0)
			dup2(null, 1);
		execlp("mksquashfs", "mksquashfs", layer, tmp, "-noappend", "-xattrs", "-no-progress",
		       "-quiet", "-comp", "zstd", (char *)NULL);
		_exit(127);
	}
	while (waitpid(pid, &st, 0) < 0)
		if (errno != EINTR) {
			st = -1;
			break;
		}
	if (st) {
		unlink(tmp);
		rc = fail(-EIO, "mksquashfs %s: failed%s", layer, "");
	} else if (rename(tmp, out) < 0) {
		rc = -errno;
		unlink(tmp);
	}
done:
	close(lock);
	return rc;
}

int juno_image_rm(const char *name)
{
	char store[STORE_LEN], path[PATH_MAX];
	struct json *j = NULL;
	int lock, rc;

	if ((lock = store_open(store, sizeof store)) < 0)
		return fail(lock, "image store: %s%s", strerror(-lock), "");
	if ((rc = load_name(store, name, &j)))
		goto out;
	snprintf(path, sizeof path, "%s/names/%s.json", store, name);
	if (unlink(path) < 0) {
		rc = fail(-errno, "%s: %s", path, strerror(errno));
		goto out;
	}
	for (const struct json *l = json_get(j, "layers") ? json_get(j, "layers")->child : NULL; l; l = l->next)
		if (l->type == JSON_STR)
			drop_unused(store, l->s);
out:
	json_free(j);
	close(lock);
	return rc;
}
