/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "internal.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* A policy is a whitelist: a list key that is absent allows nothing beyond the sandbox default. */
struct juno_policy {
	char **presets; int npresets;
	char *require_apparmor;		/* a cell must set apparmor to this profile; "" = no name fits */
	char *require_backend;		/* the spec's backend must equal this; "" = no name fits */
	char **backends; int nbackends;	/* allow-backend: the spec's backend must be listed */
	bool has_backends;
	char **routes; int nroutes;
	char **rnames; int nrnames;
	char **roots; int nroots;
	char **devices; int ndevices;
	char **nets; int nnets;
	bool has_mem, has_pids, has_cells;
	uint64_t mem, pids, cells;
	bool nesting, exec_ok, mount;
};

static void free_strv(char **v)
{
	for (char **e = v; e && *e; e++)
		free(*e);
	free(v);
}

struct juno_policy *juno_policy_new(void)
{
	struct juno_policy *p = calloc(1, sizeof *p);

	if (p)
		p->exec_ok = true;
	return p;
}

void juno_policy_free(struct juno_policy *p)
{
	if (!p)
		return;
	free_strv(p->presets);
	free(p->require_apparmor);
	free(p->require_backend);
	free_strv(p->backends);
	free_strv(p->routes);
	free_strv(p->rnames);
	free_strv(p->roots);
	free_strv(p->devices);
	free_strv(p->nets);
	free(p);
}

static bool has(char *const *v, int n, const char *s)
{
	for (int i = 0; i < n; i++) {
		if (!strcmp(v[i], s))
			return true;
	}
	return false;
}

/* add a copy unless already there */
static int add(char ***v, int *n, const char *s)
{
	char *c;

	if (has(*v, *n, s))
		return 0;
	c = strdup(s);
	return c && !juno_append(v, n, c) ? 0 : -ENOMEM;
}

static int copy_list(char ***dst, int *dn, char *const *src, int sn)
{
	for (int i = 0; i < sn; i++) {
		if (add(dst, dn, src[i]))
			return -ENOMEM;
	}
	return 0;
}

struct juno_policy *juno_policy_dup(const struct juno_policy *p)
{
	struct juno_policy *c = juno_policy_new();

	if (!c)
		return NULL;
	c->has_mem = p->has_mem; c->has_pids = p->has_pids; c->has_cells = p->has_cells;
	c->mem = p->mem; c->pids = p->pids; c->cells = p->cells;
	c->nesting = p->nesting; c->exec_ok = p->exec_ok; c->mount = p->mount;
	c->require_apparmor = p->require_apparmor ? strdup(p->require_apparmor) : NULL;
	if (p->require_apparmor && !c->require_apparmor) {
		juno_policy_free(c);
		return NULL;
	}
	c->has_backends = p->has_backends;
	c->require_backend = p->require_backend ? strdup(p->require_backend) : NULL;
	if (p->require_backend && !c->require_backend) {
		juno_policy_free(c);
		return NULL;
	}
	if (copy_list(&c->backends, &c->nbackends, p->backends, p->nbackends) ||
	    copy_list(&c->presets, &c->npresets, p->presets, p->npresets) ||
	    copy_list(&c->routes, &c->nroutes, p->routes, p->nroutes) ||
	    copy_list(&c->rnames, &c->nrnames, p->rnames, p->nrnames) ||
	    copy_list(&c->roots, &c->nroots, p->roots, p->nroots) ||
	    copy_list(&c->devices, &c->ndevices, p->devices, p->ndevices) ||
	    copy_list(&c->nets, &c->nnets, p->nets, p->nnets)) {
		juno_policy_free(c);
		return NULL;
	}
	return c;
}

/* absolute, single slashes, no trailing slash, no "." or ".." component; NULL when not acceptable */
static char *norm_path(const char *path)
{
	char *out = malloc(strlen(path) + 2), *w = out;

	if (!out)
		return NULL;
	if (path[0] != '/')
		goto bad;
	for (const char *r = path; *r;) {
		const char *e;
		size_t len;

		while (*r == '/')
			r++;
		if (!*r)
			break;
		e = r;
		while (*e && *e != '/')
			e++;
		len = e - r;
		if ((len == 1 && r[0] == '.') || (len == 2 && r[0] == '.' && r[1] == '.'))
			goto bad;
		*w++ = '/';
		memcpy(w, r, len);
		w += len;
		r = e;
	}
	if (w == out)
		*w++ = '/';
	*w = 0;
	return out;
bad:
	free(out);
	return NULL;
}

static bool under(const char *path, const char *root)
{
	size_t n = strlen(root);

	if (!strcmp(root, "/"))
		return path[0] == '/';
	return !strncmp(path, root, n) && (path[n] == 0 || path[n] == '/');
}

/* a root covers every path below it */
static bool root_covers(const char *a, const char *b) { return under(b, a); }

static int add_path(char ***v, int *n, const char *value)
{
	char *p = norm_path(value);
	int rc;

	if (!p) {
		juno_seterr("'%s' must be an absolute path without . or .. components", value);
		return -EINVAL;
	}
	rc = add(v, n, p);
	free(p);
	return rc;
}

int juno_policy_add_root(struct juno_policy *p, const char *path)
{
	return add_path(&p->roots, &p->nroots, path);
}

static int onoff(const char *value, const char *yes, const char *no, bool *out)
{
	if (!strcmp(value, yes))
		*out = true;
	else if (!strcmp(value, no))
		*out = false;
	else
		return -EINVAL;
	return 0;
}

static int policy_kv(void *ud, const char *key, const char *value)
{
	struct juno_policy *p = ud;
	uint64_t n;

	if (!strcmp(key, "allow-preset")) {
		if (!*value || strspn(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != strlen(value))
			return -EINVAL;
		return add(&p->presets, &p->npresets, value);
	}
	if (!strcmp(key, "require-apparmor")) {
		char *copy;

		if (!juno_apparmor_profile_valid(value)) {
			juno_seterr("apparmor profile must be 1 to 255 characters without whitespace");
			return -EINVAL;
		}
		copy = strdup(value);
		if (!copy)
			return -ENOMEM;
		free(p->require_apparmor);
		p->require_apparmor = copy;
		return 0;
	}
	if (!strcmp(key, "require-backend") || !strcmp(key, "allow-backend")) {
		bool req = key[1] == 'e';

		if (!juno_backend_find(value)) {
			juno_seterr("unknown backend '%s' (ns, qemu or docker)", value);
			return -EINVAL;
		}
		if (!req) {
			p->has_backends = true;
			return add(&p->backends, &p->nbackends, value);
		}
		char *copy = strdup(value);

		if (!copy)
			return -ENOMEM;
		free(p->require_backend);
		p->require_backend = copy;
		return 0;
	}
	if (!strcmp(key, "egress-allow")) {
		juno_spec *t = juno_spec_new();
		int rc = t ? juno_spec_add_proxy_allow(t, value) : -ENOMEM;

		if (!rc)
			rc = add(&p->routes, &p->nroutes, t->proxy_allow[0]);
		juno_spec_free(t);
		return rc;
	}
	if (!strcmp(key, "egress-route")) {
		struct juno_route r;
		char probe[ROUTE_NAME_MAX + 32];

		if (strlen(value) >= ROUTE_NAME_MAX)
			return -EINVAL;
		snprintf(probe, sizeof probe, "%s=https://h", value);
		if (juno_route_split(probe, &r))
			return -EINVAL;
		return add(&p->rnames, &p->nrnames, value);
	}
	if (!strcmp(key, "max-mem")) {
		if (juno_parse_size(value, &n))
			return -EINVAL;
		p->has_mem = true;
		p->mem = n;
		return 0;
	}
	if (!strcmp(key, "max-pids")) {
		if (juno_parse_number(value, &n))
			return -EINVAL;
		p->has_pids = true;
		p->pids = n;
		return 0;
	}
	if (!strcmp(key, "max-cells")) {
		if (juno_parse_number(value, &n))
			return -EINVAL;
		p->has_cells = true;
		p->cells = n;
		return 0;
	}
	if (!strcmp(key, "nesting"))
		return onoff(value, "allow", "deny", &p->nesting);
	if (!strcmp(key, "mount"))
		return onoff(value, "allow", "deny", &p->mount);
	if (!strcmp(key, "exec"))
		return onoff(value, "allow", "deny", &p->exec_ok);
	if (!strcmp(key, "writable-root"))
		return add_path(&p->roots, &p->nroots, value);
	if (!strcmp(key, "allow-device"))
		return add_path(&p->devices, &p->ndevices, value);
	if (!strcmp(key, "allow-net")) {
		static const char *const modes[] = { "none", "nat", "nat:lan", "nat:host", "host", "shared" };

		for (size_t i = 0; i < sizeof modes / sizeof *modes; i++) {
			if (!strcmp(value, modes[i]))
				return add(&p->nets, &p->nnets, value);
		}
		return -EINVAL;
	}
	juno_seterr("unknown policy key '%s'", key);
	return -EINVAL;
}

static int load_fp(FILE *fp, const char *label, struct juno_policy **out)
{
	struct juno_policy *p = juno_policy_new();
	int rc;

	if (!p)
		return -ENOMEM;
	rc = juno_kv_read(fp, label, policy_kv, p);
	if (rc) {
		juno_policy_free(p);
		return rc;
	}
	*out = p;
	return 0;
}

int juno_policy_load(const char *path, struct juno_policy **out)
{
	FILE *fp = fopen(path, "re");
	int rc;

	if (!fp) {
		juno_seterr("policy %s: %s", path, strerror(errno));
		return -errno;
	}
	rc = load_fp(fp, path, out);
	fclose(fp);
	return rc;
}

int juno_policy_parse_text(const char *text, const char *label, struct juno_policy **out)
{
	FILE *fp = fmemopen((void *)text, strlen(text), "r");
	int rc;

	if (!fp)
		return strlen(text) ? -ENOMEM : -EINVAL;
	rc = load_fp(fp, label, out);
	fclose(fp);
	return rc;
}

void juno_policy_write(const struct juno_policy *p, FILE *f)
{
	for (int i = 0; i < p->npresets; i++)
		fprintf(f, "allow-preset = %s\n", p->presets[i]);
	for (int i = 0; i < p->nnets; i++)
		fprintf(f, "allow-net = %s\n", p->nets[i]);
	for (int i = 0; i < p->nroutes; i++)
		fprintf(f, "egress-allow = %s\n", p->routes[i]);
	for (int i = 0; i < p->nrnames; i++)
		fprintf(f, "egress-route = %s\n", p->rnames[i]);
	for (int i = 0; i < p->nroots; i++)
		fprintf(f, "writable-root = %s\n", p->roots[i]);
	for (int i = 0; i < p->ndevices; i++)
		fprintf(f, "allow-device = %s\n", p->devices[i]);
	if (p->require_apparmor && *p->require_apparmor)
		fprintf(f, "require-apparmor = %s\n", p->require_apparmor);
	if (p->require_backend && *p->require_backend)
		fprintf(f, "require-backend = %s\n", p->require_backend);
	for (int i = 0; i < p->nbackends; i++)
		fprintf(f, "allow-backend = %s\n", p->backends[i]);
	if (p->has_mem)
		fprintf(f, "max-mem = %llu\n", (unsigned long long)p->mem);
	if (p->has_pids)
		fprintf(f, "max-pids = %llu\n", (unsigned long long)p->pids);
	if (p->has_cells)
		fprintf(f, "max-cells = %llu\n", (unsigned long long)p->cells);
	fprintf(f, "nesting = %s\nexec = %s\n", p->nesting ? "allow" : "deny", p->exec_ok ? "allow" : "deny");
	if (p->mount)
		fputs("mount = allow\n", f);
}

static int text_of(const struct juno_policy *p, char **text)
{
	size_t len = 0;
	FILE *mem = open_memstream(text, &len);

	if (!mem)
		return -ENOMEM;
	juno_policy_write(p, mem);
	return fclose(mem) ? -ENOMEM : 0;
}

int juno_policy_text(const juno_spec *s, char **text)
{
	return s->policy ? text_of(s->policy, text) : -ENOENT;
}

/* HOST:PORT patterns; "*.d" covers any host ending in ".d" (and "*.d" itself) */
static bool route_covers(const char *pol, const char *spec)
{
	const char *pc = strrchr(pol, ':'), *sc = strrchr(spec, ':');
	size_t ph, sh;

	if (!pc || !sc || strcmp(pc, sc))
		return false;
	ph = pc - pol;
	sh = sc - spec;
	if (ph == sh && !strncmp(pol, spec, ph))
		return true;
	return ph > 2 && pol[0] == '*' && pol[1] == '.' && sh > ph - 1 && !strncmp(spec + sh - (ph - 1), pol + 1, ph - 1);
}

static int intersect_strs(char ***v, int *n, char *const *other, int on)
{
	char **out = NULL;
	int cnt = 0;

	for (int i = 0; i < *n; i++) {
		if (has(other, on, (*v)[i])) {
			char *c = strdup((*v)[i]);

			if (!c || juno_append(&out, &cnt, c)) {
				free_strv(out);
				return -ENOMEM;
			}
		}
	}
	free_strv(*v);
	*v = out;
	*n = cnt;
	return 0;
}

/* narrower of each overlapping pair; covers(a, b): a allows everything b allows */
static int intersect_pairs(char ***v, int *n, char *const *o, int on, bool (*covers)(const char *, const char *))
{
	char **out = NULL;
	int cnt = 0;

	for (int i = 0; i < *n; i++) {
		for (int j = 0; j < on; j++) {
			const char *keep = covers((*v)[i], o[j]) ? o[j] : covers(o[j], (*v)[i]) ? (*v)[i] : NULL;

			if (keep && add(&out, &cnt, keep)) {
				free_strv(out);
				return -ENOMEM;
			}
		}
	}
	free_strv(*v);
	*v = out;
	*n = cnt;
	return 0;
}

static uint64_t min_u64(uint64_t a, uint64_t b) { return a < b ? a : b; }

/* dst becomes dst AND src: sets intersect, limits take the lower value, deny wins */
int juno_policy_tighten(struct juno_policy **dst, const struct juno_policy *src)
{
	struct juno_policy *d = *dst;

	if (!d) {
		*dst = juno_policy_dup(src);
		return *dst ? 0 : -ENOMEM;
	}
	if (intersect_strs(&d->presets, &d->npresets, src->presets, src->npresets) ||
	    intersect_strs(&d->nets, &d->nnets, src->nets, src->nnets) ||
	    intersect_strs(&d->rnames, &d->nrnames, src->rnames, src->nrnames) ||
	    intersect_strs(&d->devices, &d->ndevices, src->devices, src->ndevices) ||
	    intersect_pairs(&d->roots, &d->nroots, src->roots, src->nroots, root_covers) ||
	    intersect_pairs(&d->routes, &d->nroutes, src->routes, src->nroutes, route_covers))
		return -ENOMEM;
	/* the required profile must be one both policies ask for; two different names fit nothing,
	 * which is written as a name no spec can carry */
	if (src->require_apparmor && d->require_apparmor) {
		if (strcmp(d->require_apparmor, src->require_apparmor))
			d->require_apparmor[0] = 0;
	} else if (src->require_apparmor) {
		d->require_apparmor = strdup(src->require_apparmor);
		if (!d->require_apparmor)
			return -ENOMEM;
	}
	if (src->require_backend && d->require_backend) {
		if (strcmp(d->require_backend, src->require_backend))
			d->require_backend[0] = 0;
	} else if (src->require_backend) {
		d->require_backend = strdup(src->require_backend);
		if (!d->require_backend)
			return -ENOMEM;
	}
	if (src->has_backends) {
		if (d->has_backends) {
			if (intersect_strs(&d->backends, &d->nbackends, src->backends, src->nbackends))
				return -ENOMEM;
		} else if (copy_list(&d->backends, &d->nbackends, src->backends, src->nbackends)) {
			return -ENOMEM;
		}
		d->has_backends = true;
	}
#define LOWER(f, hf) do { \
		if (src->hf) { d->f = d->hf ? min_u64(d->f, src->f) : src->f; d->hf = true; } } while (0)
	LOWER(mem, has_mem);
	LOWER(pids, has_pids);
	LOWER(cells, has_cells);
#undef LOWER
	d->nesting = d->nesting && src->nesting;
	d->mount = d->mount && src->mount;
	d->exec_ok = d->exec_ok && src->exec_ok;
	return 0;
}

/* stable id of a policy: FNV-1a 64 over its normalised text */
void juno_policy_root_id(const struct juno_policy *p, char out[JUNO_POLICY_ID_LEN])
{
	uint64_t h = 1469598103934665603ull;
	char *text = NULL;

	if (!text_of(p, &text)) {
		for (const unsigned char *c = (const unsigned char *)text; *c; c++)
			h = (h ^ *c) * 1099511628211ull;
	}
	free(text);
	snprintf(out, JUNO_POLICY_ID_LEN, "%016llx", (unsigned long long)h);
}

int juno_spec_set_policy(juno_spec *spec, const char *file)
{
	struct juno_policy *p;
	int rc;

	if (!file || !*file)
		return -EINVAL;
	rc = juno_policy_load(file, &p);
	if (rc)
		return rc;
	if (!spec->policy_root[0])
		juno_policy_root_id(p, spec->policy_root);
	rc = juno_policy_tighten(&spec->policy, p);
	juno_policy_free(p);
	return rc;
}

/* JUNO_POLICY and the policy a parent cell left at JUNO_POLICY_IN_CELL. Anything but a clean
 * absence fails closed; inside a cell that carries a policy (marker present) absence is refused too. */
static int load_inherited(struct juno_policy **out, char root[JUNO_POLICY_ID_LEN])
{
	bool in_cell = access(JUNO_CELL_MARK, F_OK) == 0;
	const char *files[2] = { getenv("JUNO_POLICY"), JUNO_POLICY_IN_CELL };

	if (root)
		root[0] = 0;
	for (int i = 0; i < 2; i++) {
		struct juno_policy *p;
		int rc;

		if (i == 0 && (!files[0] || !*files[0]))
			continue;
		rc = juno_policy_load(files[i], &p);
		if (rc == -ENOENT && i == 1 && !in_cell)
			continue;
		if (rc) {
			juno_seterr("policy denied: policy: cannot load %s: %s", files[i], strerror(-rc));
			return -EKEYREJECTED;
		}
		if (root && (i == 1 || !root[0]))	/* the outermost policy names the family */
			juno_policy_root_id(p, root);
		rc = out ? juno_policy_tighten(out, p) : 0;
		juno_policy_free(p);
		if (rc)
			return rc;
	}
	return 0;
}

int juno_policy_inherit(struct juno_policy **out)
{
	return load_inherited(out, NULL);
}

static int deny(char *key, size_t klen, const char *k, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static int deny(char *key, size_t klen, const char *k, const char *fmt, ...)
{
	char detail[400];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(detail, sizeof detail, fmt, ap);
	va_end(ap);
	if (key && klen)
		snprintf(key, klen, "%s", k);
	juno_seterr("policy denied: %s: %s", k, detail);
	return -EKEYREJECTED;
}

/* realpath, but the last component may be missing (an overlay upper not created yet) */
static char *resolve(const char *path)
{
	char buf[PATH_MAX], *res = realpath(path, buf), *dir, *out;
	const char *slash;

	if (res)
		return strdup(buf);
	if (errno != ENOENT)
		return NULL;
	slash = strrchr(path, '/');
	if (!slash || !slash[1] || !strcmp(slash + 1, ".") || !strcmp(slash + 1, ".."))
		return NULL;
	dir = slash == path ? strdup("/") : strndup(path, slash - path);
	if (!dir)
		return NULL;
	res = realpath(dir, buf);
	free(dir);
	if (!res || !(out = malloc(strlen(buf) + strlen(slash) + 2)))
		return NULL;
	sprintf(out, "%s%s%s", buf, strcmp(buf, "/") ? "/" : "", slash + 1);
	return out;
}

/* Walk an absolute canonical path one component at a time without following symlinks. *fd pins the
 * object (O_PATH); *canon is where the kernel says it is. With allow_missing a missing last component
 * leaves *fd at -1 and *canon naming it below its parent. */
static int pin_path(const char *path, bool allow_missing, int *fd, char **canon)
{
	int cur = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC), err = 0;
	const char *pos = path, *missing = NULL;
	char link[64], buf[PATH_MAX];
	ssize_t n;

	*fd = -1;
	*canon = NULL;
	if (cur < 0)
		return -errno;
	for (;;) {
		char name[NAME_MAX + 1];
		struct stat st;
		size_t len;
		int next;

		while (*pos == '/')
			pos++;
		if (!*pos)
			break;
		len = strcspn(pos, "/");
		if (len > NAME_MAX || (len == 1 && pos[0] == '.') || (len == 2 && pos[0] == '.' && pos[1] == '.')) {
			err = -EINVAL;
			break;
		}
		memcpy(name, pos, len);
		name[len] = 0;
		next = openat(cur, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
		if (next < 0) {
			if (errno == ENOENT && allow_missing && !pos[len]) {
				missing = pos;
				break;
			}
			err = -errno;
			break;
		}
		if (fstat(next, &st) < 0 || S_ISLNK(st.st_mode) || (pos[len] && !S_ISDIR(st.st_mode))) {
			err = S_ISLNK(st.st_mode) ? -ELOOP : -ENOTDIR;
			close(next);
			break;
		}
		close(cur);
		cur = next;
		pos += len;
	}
	if (err) {
		close(cur);
		return err;
	}
	snprintf(link, sizeof link, "/proc/self/fd/%d", cur);
	n = readlink(link, buf, sizeof buf - 1);
	if (n < 0) {
		err = -errno;
		close(cur);
		return err;
	}
	buf[n] = 0;
	if (missing) {
		size_t l = strlen(buf);

		snprintf(buf + l, sizeof buf - l, "%s%s", l > 1 ? "/" : "", missing);
		close(cur);
		cur = -1;
	}
	*canon = strdup(buf);
	if (!*canon) {
		if (cur >= 0)
			close(cur);
		return -ENOMEM;
	}
	*fd = cur;
	return 0;
}

/* Every rw source (dir root, overlay upper, rw bind) is walked without following symlinks and judged
 * by the path of the object found. mpath/rpath, when given, receive those canonical paths: the cell
 * opens exactly them (again without symlinks) and mounts from that fd, so the checked object is the
 * mounted one. */
static int check_writable(const juno_spec *s, const struct juno_policy *p, juno_spec *canon, char **mpath, char **rpath,
			  char *key, size_t klen)
{
	char **roots = NULL;
	int nroots = 0, rc = 0;

	for (int i = 0; i < p->nroots; i++) {
		char *r = resolve(p->roots[i]);

		if (r && juno_append(&roots, &nroots, r))
			rc = -ENOMEM;
	}
	for (int i = -2; i < s->nmounts && !rc; i++) {
		const char *src;
		char *res, *pinned = NULL;
		int fd = -1, perr = 0;
		bool ok = false;

		if (i == -2)
			src = s->root_kind == JUNO_ROOT_DIR ? s->root_path : NULL;
		else if (i == -1)
			src = s->root_kind == JUNO_ROOT_OVERLAY ? s->root_path : NULL;
		else	/* a delegated child's read-only binds are pinned and judged like writable ones */
			src = (s->mounts[i].kind == JUNO_MOUNT_BIND && !(s->mounts[i].flags & (JUNO_MNT_INTERNAL | JUNO_MNT_DEVICE)) &&
			       (!(s->mounts[i].flags & JUNO_MNT_RO) || s->parent)) ||
			      s->mounts[i].kind == JUNO_MOUNT_COW ? s->mounts[i].src : NULL;
		if (!src)
			continue;
		res = resolve(src);
		if (res)
			perr = pin_path(res, !mpath, &fd, &pinned);
		for (int j = 0; pinned && j < nroots; j++)
			ok |= under(pinned, roots[j]);
		if (!ok) {
			rc = perr ? deny(key, klen, "writable-root", "%s cannot be pinned (%s)", src, strerror(-perr)) :
			     deny(key, klen, "writable-root", "%s (resolves to %s) is not under any writable-root", src,
				  pinned ? pinned : "nothing");
		} else if (canon && i >= 0) {
			free(canon->mounts[i].src);
			canon->mounts[i].src = strdup(pinned);
		} else if (canon) {
			free(canon->root_path);
			canon->root_path = strdup(pinned);
		}
		if (fd >= 0)
			close(fd);
		if (ok && mpath && i >= 0)
			mpath[i] = pinned;
		else if (ok && mpath && i < 0 && !*rpath)
			*rpath = pinned;
		else
			free(pinned);
		free(res);
	}
	free_strv(roots);
	return rc;
}

static bool device_allowed(const struct juno_policy *p, const char *src)
{
	char *res = resolve(src);
	bool ok = false;

	for (int i = 0; res && !ok && i < p->ndevices; i++) {
		char *d = resolve(p->devices[i]);

		ok = under(res, d ? d : p->devices[i]);
		free(d);
	}
	free(res);
	return ok;
}

static bool is_device(const char *src)
{
	struct stat st;

	return !stat(src, &st) && (S_ISBLK(st.st_mode) || S_ISCHR(st.st_mode));
}

/* a bind of a block or char device, rw or ro, needs allow-device */
static int check_devices(const juno_spec *s, const struct juno_policy *p, char *key, size_t klen)
{
	for (int i = 0; i < s->nmounts; i++) {
		if (s->mounts[i].kind == JUNO_MOUNT_BIND && !(s->mounts[i].flags & JUNO_MNT_INTERNAL) &&
		    is_device(s->mounts[i].src) &&
		    !device_allowed(p, s->mounts[i].src))
			return deny(key, klen, "allow-device", "device %s is not allowed", s->mounts[i].src);
	}
	return 0;
}

struct peer_count { const char *self; char root[JUNO_POLICY_ID_LEN]; int n; };

static void count_peer(const char *name, const char *state, int pid, long up, int restarts, void *ud)
{
	struct peer_count *c = ud;
	char rdir[512], ddir[512], path[1100];
	juno_spec *sp = NULL;

	(void)state; (void)pid; (void)up; (void)restarts;
	if (!strcmp(name, c->self) || juno_dirs(name, rdir, ddir, sizeof rdir) < 0)
		return;
	snprintf(path, sizeof path, "%s/spec", ddir);
	if (juno_spec_load(path, &sp))
		return;
	if (sp->policy_root[0] && !strcmp(sp->policy_root, c->root))
		c->n++;
	juno_spec_free(sp);
}

/* the id peers are counted by: the outermost inherited policy, else the spec's first policy */
static int family_id(const juno_spec *s, const struct juno_policy *merged, char id[JUNO_POLICY_ID_LEN])
{
	int rc = load_inherited(NULL, id);

	if (rc)
		return rc;
	if (!id[0] && s->policy_root[0])
		memcpy(id, s->policy_root, JUNO_POLICY_ID_LEN);
	else if (!id[0] && merged)
		juno_policy_root_id(merged, id);
	return 0;
}

/* record the family id in the spec so peers can count this cell */
int juno_policy_stamp(juno_spec *s)
{
	char id[JUNO_POLICY_ID_LEN];
	int rc;

	if (!s->policy)
		return 0;
	rc = family_id(s, s->policy, id);
	if (!rc && id[0])
		memcpy(s->policy_root, id, sizeof id);
	return rc;
}

int juno_policy_lock(const juno_spec *s, int *fd)
{
	char id[JUNO_POLICY_ID_LEN], rdir[512], ddir[512], path[600], *slash;
	int rc;

	*fd = -1;
	rc = family_id(s, s->policy, id);
	if (rc)
		return rc;
	if (!id[0] || juno_dirs("x", rdir, ddir, sizeof rdir) < 0)
		return 0;
	slash = strrchr(rdir, '/');
	if (!slash)
		return -EINVAL;
	*slash = 0;
	snprintf(path, sizeof path, "%s/.policy-%s.lock", rdir, id);
	*fd = open(path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (*fd < 0)
		return -errno;
	if (flock(*fd, LOCK_EX) < 0) {
		rc = -errno;
		close(*fd);
		*fd = -1;
		return rc;
	}
	return 0;
}

/* the policy in force for s: its own, tightened by what is inherited; *out NULL when none */
static int effective(const juno_spec *s, struct juno_policy **out)
{
	*out = s->policy ? juno_policy_dup(s->policy) : NULL;
	if (s->policy && !*out)
		return -ENOMEM;
	return juno_policy_inherit(out);
}

int juno_policy_pin(const juno_spec *s, char **mpath, unsigned char *devok, char **rpath)
{
	struct juno_policy *p;
	char key[64];
	int rc = effective(s, &p);

	for (int i = 0; i < s->nmounts; i++) {
		mpath[i] = NULL;
		devok[i] = s->mounts[i].kind == JUNO_MOUNT_BIND && is_device(s->mounts[i].src) &&
			   (!p || device_allowed(p, s->mounts[i].src));
	}
	*rpath = NULL;
	if (!rc && p) {
		rc = check_writable(s, p, NULL, mpath, rpath, key, sizeof key);
		if (rc) {
			for (int i = 0; i < s->nmounts; i++) {
				free(mpath[i]);
				mpath[i] = NULL;
			}
			free(*rpath);
			*rpath = NULL;
		}
	}
	juno_policy_free(p);
	return rc;
}

int juno_policy_verify(const juno_spec *s, const char *name, juno_spec *canon, char *key, size_t klen)
{
	struct juno_policy *p;
	const char *net;
	int rc = effective(s, &p);

	if (rc) {
		if (key && klen)
			snprintf(key, klen, "policy");
		juno_policy_free(p);
		return rc;
	}
	if (!p)
		return 0;

	if (s->preset_used && !has(p->presets, p->npresets, s->preset_used))
		rc = deny(key, klen, "allow-preset", "preset '%s' is not allowed", s->preset_used);
	if (!rc && p->require_apparmor &&
	    (!s->apparmor || strcmp(s->apparmor, p->require_apparmor)))
		rc = deny(key, klen, "require-apparmor", "policy requires apparmor = %s",
			  p->require_apparmor);
	if (!rc && p->require_backend && strcmp(s->backend, p->require_backend))
		rc = deny(key, klen, "require-backend", "policy requires backend = %s", p->require_backend);
	if (!rc && p->has_backends && !has(p->backends, p->nbackends, s->backend))
		rc = deny(key, klen, "allow-backend", "backend '%s' is not allowed", s->backend);
	net = s->net == JUNO_NET_NONE ? "none" : s->net == JUNO_NET_HOST ? "host" : s->net == JUNO_NET_SHARED ? "shared" :
	      s->nat_host ? "nat:host" : s->nat_lan ? "nat:lan" : "nat";
	if (!rc && strcmp(net, "none") && !has(p->nets, p->nnets, net))
		rc = deny(key, klen, "allow-net", "net mode '%s' is not allowed", net);
	if (!rc && s->nesting && !p->nesting)
		rc = deny(key, klen, "nesting", "nesting is not allowed");
	/* 21 is CAP_SYS_ADMIN: keeping it is mounting inside too */
	if (!rc && (s->mount_ok || (s->keepcaps >> 21 & 1)) && !p->mount)
		rc = deny(key, klen, "mount", "mounting inside the cell is not allowed");
	if (!rc && s->dev_mode == JUNO_FS_HOST && !device_allowed(p, "/dev"))
		rc = deny(key, klen, "allow-device", "dev = host needs allow-device = /dev");
	if (!rc && p->has_mem && (!s->limit_set[JUNO_LIMIT_MEMORY] || s->limit[JUNO_LIMIT_MEMORY] > p->mem)) {
		rc = s->limit_set[JUNO_LIMIT_MEMORY] ?
			deny(key, klen, "max-mem", "mem %llu exceeds %llu", (unsigned long long)s->limit[JUNO_LIMIT_MEMORY],
			     (unsigned long long)p->mem) :
			deny(key, klen, "max-mem", "no mem limit set, policy caps it at %llu", (unsigned long long)p->mem);
	}
	if (!rc && p->has_pids && (!s->limit_set[JUNO_LIMIT_PIDS] || s->limit[JUNO_LIMIT_PIDS] > p->pids)) {
		rc = s->limit_set[JUNO_LIMIT_PIDS] ?
			deny(key, klen, "max-pids", "pids %llu exceeds %llu", (unsigned long long)s->limit[JUNO_LIMIT_PIDS],
			     (unsigned long long)p->pids) :
			deny(key, klen, "max-pids", "no pids limit set, policy caps it at %llu", (unsigned long long)p->pids);
	}
	for (int i = 0; !rc && i < s->nproxy; i++) {
		bool ok = false;

		for (int j = 0; j < p->nroutes; j++)
			ok |= route_covers(p->routes[j], s->proxy_allow[i]);
		if (!ok)
			rc = deny(key, klen, "egress-allow", "route %s is not allowed", s->proxy_allow[i]);
	}
	for (int i = 0; !rc && i < s->nroutes; i++) {
		struct juno_route r;
		char hp[ROUTE_HOST_MAX + 8];
		bool ok = false;

		if (juno_route_split(s->routes[i], &r)) {
			rc = deny(key, klen, "egress-route", "malformed route");
			break;
		}
		if (!has(p->rnames, p->nrnames, r.name)) {
			rc = deny(key, klen, "egress-route", "route %s is not allowed", r.name);
			break;
		}
		snprintf(hp, sizeof hp, "%s:%d", r.host, r.port);
		for (int j = 0; j < p->nroutes; j++)
			ok |= route_covers(p->routes[j], hp);
		if (!ok)
			rc = deny(key, klen, "egress-allow", "route %s host %s is not allowed", r.name, hp);
	}
	if (!rc)
		rc = check_writable(s, p, canon, NULL, NULL, key, klen);
	if (!rc)
		rc = check_devices(s, p, key, klen);
	if (!rc && name && p->has_cells) {
		struct peer_count c = { .self = name };

		rc = family_id(s, p, c.root);
		if (!rc && c.root[0])
			juno_list(count_peer, &c);
		if (!rc && (uint64_t)c.n >= p->cells)
			rc = deny(key, klen, "max-cells", "%d cells already run under this policy (max %llu)", c.n,
				  (unsigned long long)p->cells);
	}
	juno_policy_free(p);
	return rc;
}

int juno_spec_check_policy(const juno_spec *s, char *key, size_t klen)
{
	return juno_policy_verify(s, NULL, NULL, key, klen);
}

int juno_policy_exec_allowed(const juno_spec *s)
{
	return !s->policy || s->policy->exec_ok;
}
