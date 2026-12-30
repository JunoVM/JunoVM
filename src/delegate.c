/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Child-cell delegation: a cell with `delegate = yes` gets a second socket at /run/juno.sock served by
 * its own host-side supervisor. A child is started by that supervisor, never by the cell, so the
 * cell never needs to create a namespace and cannot unmount its way out of the limits (docs/delegation.md). */
#include "internal.h"
#include "image.h"
#include "json.h"
#include "ns/ns.h"
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHILD_NAME_MAX 40
#define DEFAULT_MAX_CELLS 16
#define REQUEST_MAX 65536
#define PB 512
#define STOP_WAIT_MS 6000

/* --- small helpers --- */

static int bases(char *rbase, char *dbase)
{
	char r[PB], d[PB];

	if (juno_dirs("x", r, d, PB) < 0)
		return -EINVAL;
	*strrchr(r, '/') = 0;
	*strrchr(d, '/') = 0;
	snprintf(rbase, PB, "%s", r);
	snprintf(dbase, PB, "%s", d);
	return 0;
}

static bool under(const char *path, const char *root)
{
	size_t n = strlen(root);

	if (!strcmp(root, "/"))
		return path[0] == '/';
	return !strncmp(path, root, n) && (path[n] == 0 || path[n] == '/');
}

static bool short_ok(const char *n)
{
	size_t len = n ? strlen(n) : 0;

	if (!len || len > CHILD_NAME_MAX || n[0] == '-')
		return false;
	for (; *n; n++) {
		if (!((*n >= 'a' && *n <= 'z') || (*n >= 'A' && *n <= 'Z') || (*n >= '0' && *n <= '9') ||
		      *n == '-' || *n == '_'))
			return false;
	}
	return true;
}

/* realpath; a missing last component is kept below its resolved directory */
static char *resolve(const char *path)
{
	char buf[PATH_MAX], *dir, *out;
	const char *slash;

	if (realpath(path, buf))
		return strdup(buf);
	if (errno != ENOENT)
		return NULL;
	slash = strrchr(path, '/');
	if (!slash || !slash[1])
		return NULL;
	dir = slash == path ? strdup("/") : strndup(path, slash - path);
	if (!dir)
		return NULL;
	if (!realpath(dir, buf)) {
		free(dir);
		return NULL;
	}
	free(dir);
	out = malloc(strlen(buf) + strlen(slash) + 2);
	if (out)
		sprintf(out, "%s%s%s", buf, strcmp(buf, "/") ? "/" : "", slash + 1);
	return out;
}

static int denied(char *key, size_t kl, const char *k, const char *fmt, ...) __attribute__((format(printf, 4, 5)));
static int denied(char *key, size_t kl, const char *k, const char *fmt, ...)
{
	char detail[400];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(detail, sizeof detail, fmt, ap);
	va_end(ap);
	if (key && kl)
		snprintf(key, kl, "%s", k);
	juno_seterr("policy denied: %s: %s", k, detail);
	return -EKEYREJECTED;
}

/* --- supervisor side: what the cell is given --- */

int juno_find_bin(char *out, size_t len)
{
	const char *e = getenv("JUNO_BIN");
	char exe[PB], init[PB - 32], *slash;
	ssize_t n;

	if (e && *e && access(e, X_OK) == 0) {
		snprintf(out, len, "%s", e);
		return 0;
	}
	n = readlink("/proc/self/exe", exe, sizeof exe - 1);
	if (n > 0) {
		exe[n] = 0;
		slash = strrchr(exe, '/');
		if (slash && !strcmp(slash + 1, "juno")) {
			snprintf(out, len, "%s", exe);
			return 0;
		}
	}
	if (ns_init_find(init, sizeof init) == 0 && (slash = strrchr(init, '/'))) {
		*slash = 0;
		snprintf(out, len, "%s/juno", init);
		if (access(out, X_OK) == 0)
			return 0;
		snprintf(out, len, "%s/../../bin/juno", init);
		if (access(out, X_OK) == 0)
			return 0;
	}
	return -ENOENT;
}

/* After the policy check, on the copy the supervisor runs: the broker socket, the juno binary when
 * one is found, and JUNO_BROKER. None of it is saved or judged by the policy. */
int juno_deleg_prepare(juno_spec *s, const char *bsock)
{
	char bin[PB];
	int rc = juno_spec_add_mount(s, JUNO_MOUNT_BIND, bsock, JUNO_BROKER_PATH, JUNO_MNT_RO | JUNO_MNT_INTERNAL);

	if (!rc && juno_find_bin(bin, sizeof bin) == 0)
		rc = juno_spec_add_mount(s, JUNO_MOUNT_BIND, bin, JUNO_BROKER_BIN, JUNO_MNT_RO | JUNO_MNT_INTERNAL);
	if (!rc)
		rc = juno_spec_set_env(s, JUNO_BROKER_ENV, JUNO_BROKER_PATH);
	return rc;
}

/* --- the child spec: parsed on the host, then tightened --- */

static const char *const banned_keys[] = {
	"policy", "policy-data", "policy-root", "secret-source", "egress-route-header", "parent", "publish", NULL,
};

struct kvctx { juno_spec *spec; char key[64]; };

static int child_kv(void *ud, const char *key, const char *value)
{
	struct kvctx *k = ud;

	for (int i = 0; banned_keys[i]; i++) {
		if (!strcmp(key, banned_keys[i])) {
			snprintf(k->key, sizeof k->key, "%s", key);
			juno_seterr("policy denied: %s: not allowed in a start requested from inside a cell", key);
			return -EKEYREJECTED;
		}
	}
	return juno_spec_set_option(k->spec, key, value);
}

struct roots { char **src, **dst, **real; int n; };

static void roots_free(struct roots *r)
{
	for (int i = 0; i < r->n; i++) {
		free(r->src[i]);
		free(r->dst[i]);
		free(r->real[i]);
	}
	free(r->src);
	free(r->dst);
	free(r->real);
}

/* the parent's writable binds: where a child's sources may come from */
static int roots_load(const juno_spec *par, struct roots *r)
{
	for (int i = 0; i < par->nmounts; i++) {
		const struct juno_mount *m = &par->mounts[i];
		char *real;
		void *a, *b, *c;

		if (m->kind != JUNO_MOUNT_BIND || (m->flags & (JUNO_MNT_RO | JUNO_MNT_INTERNAL)))
			continue;
		real = resolve(m->src);
		if (!real)
			continue;
		a = realloc(r->src, sizeof *r->src * (r->n + 1));
		if (a)
			r->src = a;
		b = realloc(r->dst, sizeof *r->dst * (r->n + 1));
		if (b)
			r->dst = b;
		c = realloc(r->real, sizeof *r->real * (r->n + 1));
		if (c)
			r->real = c;
		if (!a || !b || !c) {
			free(real);
			return -ENOMEM;
		}
		r->src[r->n] = strdup(m->src);
		r->dst[r->n] = strdup(m->dst);
		r->real[r->n] = real;
		r->n++;
	}
	return 0;
}

static bool has_dotdot(const char *p)
{
	for (const char *s = p; *s;) {
		size_t len;

		while (*s == '/')
			s++;
		len = strcspn(s, "/");
		if (len == 2 && s[0] == '.' && s[1] == '.')
			return true;
		s += len;
	}
	return false;
}

/* A source the cell names: a path as the cell sees it (below one of the parent's writable binds) or a
 * host path. The result is the resolved host path, which must lie inside a writable bind of the parent. */
static int map_source(const struct roots *r, const char *what, const char *p, char **out, char *key, size_t kl)
{
	int best = -1;
	size_t bl = 0;
	char *host, *res;
	bool ok = false;

	if (p[0] != '/' || has_dotdot(p))
		return denied(key, kl, what, "%s must be an absolute path without '..'", p);
	for (int i = 0; i < r->n; i++) {
		if (under(p, r->dst[i]) && (best < 0 || strlen(r->dst[i]) >= bl)) {
			best = i;
			bl = strlen(r->dst[i]);
		}
	}
	if (best >= 0) {
		const char *rest = strcmp(r->dst[best], "/") ? p + bl : p;

		host = malloc(strlen(r->src[best]) + strlen(rest) + 1);
		if (!host)
			return -ENOMEM;
		sprintf(host, "%s%s", r->src[best], rest);
	} else if (!(host = strdup(p))) {
		return -ENOMEM;
	}
	res = resolve(host);
	free(host);
	for (int j = 0; res && j < r->n; j++)
		ok |= under(res, r->real[j]);
	if (!ok) {
		free(res);
		return denied(key, kl, what, "%s is not inside a writable bind or the workspace of the delegating cell", p);
	}
	*out = res;
	return 0;
}

static bool cidr_covers(const char *outer, const char *inner)
{
	uint32_t oa, ia, mask;
	int op, ip;

	if (juno_parse_cidr(outer, &oa, &op) || juno_parse_cidr(inner, &ia, &ip) || op > ip)
		return false;
	mask = op ? htonl(~0u << (32 - op)) : 0;
	return !((oa ^ ia) & mask);
}

static int net_rank_check(const juno_spec *par, const juno_spec *c, char *key, size_t kl)
{
	if (c->net == JUNO_NET_SHARED && (par->net != JUNO_NET_SHARED || strcmp(par->netname, c->netname)))
		return denied(key, kl, "allow-net", "shared:%s is not the network of the delegating cell", c->netname);
	if (c->idmap_full && !par->idmap_full)
		return denied(key, kl, "idmap", "idmap = full is wider than the delegating cell's");
	if (c->compat32 && !par->compat32)
		return denied(key, kl, "compat32", "compat32 is wider than the delegating cell's");
	if (c->keepcaps & ~par->keepcaps)
		return denied(key, kl, "keep-cap", "capabilities beyond the delegating cell's");
	{
		static const int rank[] = { 1, 2, 0, 3, 1, 2 };	/* default, strict, off, allowlist, learn, file */

		if (rank[c->seccomp] < rank[par->seccomp])
			return denied(key, kl, "seccomp", "a weaker syscall filter than the delegating cell's");
	}
	return 0;
}

/* the policy text a parent's own spec implies: what its children may be at most */
static int derived_policy(const juno_spec *par, const struct roots *r, struct juno_policy **out)
{
	char *text = NULL;
	size_t len = 0;
	FILE *m = open_memstream(&text, &len);
	int rc;

	if (!m)
		return -ENOMEM;
	fputs("allow-preset = agent\nallow-preset = service\nnesting = deny\n", m);
	if (par->net == JUNO_NET_SHARED)
		fputs("allow-net = shared\n", m);
	if (par->net == JUNO_NET_NAT || par->net == JUNO_NET_HOST) {
		fputs("allow-net = nat\n", m);
		if (par->nat_lan || par->net == JUNO_NET_HOST)
			fputs("allow-net = nat:lan\n", m);
		if (par->nat_host || par->net == JUNO_NET_HOST)
			fputs("allow-net = nat:host\n", m);
		if (par->net == JUNO_NET_HOST)
			fputs("allow-net = host\n", m);
	}
	for (int i = 0; i < par->nproxy; i++)
		fprintf(m, "egress-allow = %s\n", par->proxy_allow[i]);
	for (int i = 0; i < par->nroutes; i++) {
		struct juno_route rt;

		if (!juno_route_split(par->routes[i], &rt))
			fprintf(m, "egress-route = %s\negress-allow = %s:%d\n", rt.name, rt.host, rt.port);
	}
	for (int i = 0; i < r->n; i++)
		fprintf(m, "writable-root = %s\n", r->real[i]);
	if (fclose(m)) {
		free(text);
		return -ENOMEM;
	}
	rc = juno_policy_parse_text(text, "delegation", out);
	free(text);
	return rc;
}

/* Parse the cell's text, then make it no wider than the delegating cell. 0 or -errno; -EKEYREJECTED
 * names the key in key. */
static int build_child(const juno_spec *par, const char *pname, const char *full, const char *text,
	juno_spec **out, char *key, size_t kl)
{
	struct kvctx kc = { .spec = juno_spec_new() };
	struct roots r = { 0 };
	struct juno_policy *pol = NULL, *derived = NULL;
	char rdir[PB], ddir[PB];
	FILE *fp;
	juno_spec *c = kc.spec;
	int rc;

	if (!c)
		return -ENOMEM;
	key[0] = 0;
	if (!text || !*text || !(fp = fmemopen((void *)text, strlen(text), "r"))) {
		juno_spec_free(c);
		juno_seterr("start needs a non-empty spec");
		return -EINVAL;
	}
	rc = juno_kv_read(fp, "spec", child_kv, &kc);
	fclose(fp);
	if (rc) {
		if (kc.key[0]) {
			snprintf(key, kl, "%s", kc.key);
			rc = -EKEYREJECTED;
		}
		goto out;
	}
	if ((!c->argv || !c->argv[0]) && c->root_kind == JUNO_ROOT_IMAGE && c->image) {
		struct juno_image img;	/* the image's argv is the default, as at juno_start */

		if (!juno_image_resolve(c->image, &img)) {
			if (img.nargv)
				rc = juno_spec_set_argv(c, img.argv);
			juno_image_free(&img);
			if (rc)
				goto out;
		}
	}
	if (!c->argv || !c->argv[0]) {
		juno_seterr("spec: no command given");
		rc = -EINVAL;
		goto out;
	}
	if ((rc = roots_load(par, &r)))
		goto out;

	/* root: host-ro, or an overlay/dir under the parent's writable binds on the parent's own lowers */
	for (int i = 0; i < c->nlayers && !rc; i++) {
		bool ok = false;

		for (int j = 0; j < par->nlayers; j++)
			ok |= !strcmp(c->layers[i], par->layers[j]);
		if (!ok)
			rc = denied(key, kl, "layer", "%s is not a lower layer of the delegating cell", c->layers[i]);
	}
	if (!rc && c->root_path && (c->root_kind == JUNO_ROOT_DIR || c->root_kind == JUNO_ROOT_OVERLAY)) {
		char *res = NULL;

		rc = map_source(&r, "root", c->root_path, &res, key, kl);
		if (!rc) {
			free(c->root_path);
			c->root_path = res;
		}
	}
	for (int i = 0; i < c->nmounts && !rc; i++) {
		char *res = NULL;

		if (c->mounts[i].kind != JUNO_MOUNT_BIND && c->mounts[i].kind != JUNO_MOUNT_COW)
			continue;
		if (c->mounts[i].src) {	/* a cow mount without an upper gets its own in the data dir */
			rc = map_source(&r, "bind", c->mounts[i].src, &res, key, kl);
			if (!rc) {
				free(c->mounts[i].src);
				c->mounts[i].src = res;
			}
		}
		/* a cow lower is read through the overlay: it must sit under the parent's binds too */
		if (!rc && c->mounts[i].kind == JUNO_MOUNT_COW) {
			res = NULL;
			rc = map_source(&r, "bind-cow", c->mounts[i].lower, &res, key, kl);
			if (!rc) {
				free(c->mounts[i].lower);
				c->mounts[i].lower = res;
			}
		}
	}
	if (rc)
		goto out;
	if ((rc = net_rank_check(par, c, key, kl)))
		goto out;

	/* egress: allows must sit inside the parent's, its denies carry over */
	for (int i = 0; i < c->n_allow && !rc; i++) {
		bool ok = false;

		for (int j = 0; j < par->n_allow; j++)
			ok |= cidr_covers(par->egress_allow[j], c->egress_allow[i]);
		if (!ok)
			rc = denied(key, kl, "egress-allow", "%s is not covered by the delegating cell's egress-allow", c->egress_allow[i]);
	}
	for (int i = 0; i < par->n_deny && !rc; i++)
		rc = juno_spec_add_egress(c, 0, par->egress_deny[i]);
	for (int i = 0; i < c->nroutes && !rc; i++) {
		struct juno_route cr;
		bool ok = false;

		if (juno_route_split(c->routes[i], &cr)) {
			rc = denied(key, kl, "egress-route", "malformed route");
			break;
		}
		for (int j = 0; j < par->nroutes; j++)
			ok |= !strcmp(par->routes[j], c->routes[i]);
		if (!ok) {
			rc = denied(key, kl, "egress-route", "route %s is not one of the delegating cell's", cr.name);
			break;
		}
		for (int j = 0; j < par->nrhdr && !rc; j++) {	/* the secrets stay on the host: the child gets the same headers */
			char route[ROUTE_NAME_MAX + 8], hdr[ROUTE_HDR_MAX + 8], sec[SECRET_NAME_MAX + 8];

			if (!juno_route_header_split(par->route_hdrs[j], route, hdr, sec) && !strcmp(route, cr.name))
				rc = juno_spec_add_route_header(c, par->route_hdrs[j]);
		}
		if (!rc && !c->secret_source && par->secret_source)
			rc = juno_spec_set_secret_source(c, par->secret_source);
	}
	if (rc)
		goto out;

	/* policy: the delegating cell's own, tightened by what its spec implies, plus its children's own directory */
	if (par->policy) {
		pol = juno_policy_dup(par->policy);
		if (!pol) {
			rc = -ENOMEM;
			goto out;
		}
	}
	if ((rc = derived_policy(par, &r, &derived)) || (rc = juno_policy_tighten(&pol, derived)))
		goto out;
	if (juno_dirs(full, rdir, ddir, PB) < 0 || (rc = juno_policy_add_root(pol, ddir)))
		goto out;
	juno_policy_free(c->policy);
	c->policy = pol;
	pol = NULL;
	memcpy(c->policy_root, par->policy_root, sizeof c->policy_root);
	c->parent = strdup(pname);
	if (!c->parent) {
		rc = -ENOMEM;
		goto out;
	}
	{	/* judged now so a refusal is POLICY_DENIED here and not a failed start later */
		juno_spec *canon = juno_spec_dup(c);

		rc = canon ? juno_policy_verify(c, full, canon, key, kl) : -ENOMEM;
		if (!rc) {
			juno_spec_free(c);
			c = canon;
		} else {
			juno_spec_free(canon);
		}
	}
out:
	juno_policy_free(pol);
	juno_policy_free(derived);
	roots_free(&r);
	if (rc) {
		juno_spec_free(c);
		return rc;
	}
	*out = c;
	return 0;
}

/* --- quotas: charged to every delegating ancestor --- */

struct live { char name[88], parent[88]; };
struct lv { struct live *v; int n; };

static void lv_add(const char *name, const char *state, int pid, long up, int restarts, const char *parent, void *ud)
{
	struct lv *l = ud;
	struct live *grown;

	(void)state; (void)pid; (void)up; (void)restarts;
	grown = realloc(l->v, sizeof *grown * (l->n + 1));
	if (!grown)
		return;
	l->v = grown;
	snprintf(l->v[l->n].name, sizeof l->v[l->n].name, "%s", name);
	snprintf(l->v[l->n].parent, sizeof l->v[l->n].parent, "%s", parent);
	l->n++;
}

static const char *parent_of(const struct lv *l, const char *name)
{
	for (int i = 0; i < l->n; i++) {
		if (!strcmp(l->v[i].name, name))
			return l->v[i].parent;
	}
	return "";
}

static bool descends(const struct lv *l, const char *cell, const char *anc)
{
	for (int depth = 0; depth < 32 && cell && *cell; depth++) {
		cell = parent_of(l, cell);
		if (!strcmp(cell, anc))
			return true;
	}
	return false;
}

static int load_spec_of(const char *name, juno_spec **out)
{
	char rdir[PB], ddir[PB], path[PB + 8];

	if (juno_dirs(name, rdir, ddir, PB) < 0)
		return -EINVAL;
	snprintf(path, sizeof path, "%s/spec", ddir);
	return juno_spec_load(path, out);
}

/* 0, or -EDQUOT (code QUOTA) when starting a child with these limits would pass a quota of self or of an
 * ancestor; exclude names a cell that is being replaced */
static int quota_check(const char *self, const char *exclude, const juno_spec *child)
{
	struct lv l = { 0 };
	char anc[88];
	int rc = 0;

	juno_list_ex(lv_add, &l);
	snprintf(anc, sizeof anc, "%s", self);
	for (int depth = 0; anc[0] && depth < 32 && !rc; depth++) {
		juno_spec *as = NULL;
		uint64_t n = 0, mem = 0, pids = 0, disk = 0, qcells;

		if (load_spec_of(anc, &as))
			break;
		qcells = as->deleg_cells ? as->deleg_cells : DEFAULT_MAX_CELLS;
		for (int i = 0; i < l.n; i++) {
			juno_spec *ds = NULL;

			if ((exclude && !strcmp(l.v[i].name, exclude)) || !descends(&l, l.v[i].name, anc))
				continue;
			n++;
			if (!load_spec_of(l.v[i].name, &ds)) {
				mem += ds->limit_set[JUNO_LIMIT_MEMORY] ? ds->limit[JUNO_LIMIT_MEMORY] : 0;
				disk += ds->limit_set[JUNO_LIMIT_DISK] ? ds->limit[JUNO_LIMIT_DISK] : 0;
				pids += ds->limit_set[JUNO_LIMIT_PIDS] ? ds->limit[JUNO_LIMIT_PIDS] : 0;
				juno_spec_free(ds);
			}
		}
		if (n + 1 > qcells) {
			juno_seterr("quota: %llu of %llu cells already run under '%s'", (unsigned long long)n,
				(unsigned long long)qcells, anc);
			rc = -EDQUOT;
		} else if (as->deleg_mem && !child->limit_set[JUNO_LIMIT_MEMORY]) {
			juno_seterr("quota: '%s' caps the memory of its children, so a child must set mem", anc);
			rc = -EDQUOT;
		} else if (as->deleg_mem && mem + child->limit[JUNO_LIMIT_MEMORY] > as->deleg_mem) {
			juno_seterr("quota: mem %llu + %llu in use passes the %llu of '%s'", (unsigned long long)child->limit[JUNO_LIMIT_MEMORY],
				(unsigned long long)mem, (unsigned long long)as->deleg_mem, anc);
			rc = -EDQUOT;
		} else if (as->deleg_disk && !child->limit_set[JUNO_LIMIT_DISK]) {
			juno_seterr("quota: '%s' caps the disk of its children, so a child must set disk-max", anc);
			rc = -EDQUOT;
		} else if (as->deleg_disk && disk + child->limit[JUNO_LIMIT_DISK] > as->deleg_disk) {
			juno_seterr("quota: disk-max %llu + %llu in use passes the %llu of '%s'", (unsigned long long)child->limit[JUNO_LIMIT_DISK],
				(unsigned long long)disk, (unsigned long long)as->deleg_disk, anc);
			rc = -EDQUOT;
		} else if (as->deleg_pids && !child->limit_set[JUNO_LIMIT_PIDS]) {
			juno_seterr("quota: '%s' caps the pids of its children, so a child must set pids", anc);
			rc = -EDQUOT;
		} else if (as->deleg_pids && pids + child->limit[JUNO_LIMIT_PIDS] > as->deleg_pids) {
			juno_seterr("quota: pids %llu + %llu in use passes the %llu of '%s'", (unsigned long long)child->limit[JUNO_LIMIT_PIDS],
				(unsigned long long)pids, (unsigned long long)as->deleg_pids, anc);
			rc = -EDQUOT;
		}
		anc[0] = 0;
		if (as->parent)
			snprintf(anc, sizeof anc, "%s", as->parent);
		juno_spec_free(as);
	}
	free(l.v);
	return rc;
}

/* starts and quota checks are serialised across the whole tree */
static int held_lock = -1;

/* a detached supervisor forked while the lock is held must not keep it */
void juno_deleg_drop_lock(void)
{
	if (held_lock >= 0)
		close(held_lock);
	held_lock = -1;
}

static int quota_lock(int *fd)
{
	char r[PB], d[PB], path[PB + 24];

	*fd = -1;
	if (bases(r, d))
		return -EINVAL;
	snprintf(path, sizeof path, "%s/.delegate.lock", r);
	*fd = open(path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (*fd < 0)
		return -errno;
	if (flock(*fd, LOCK_EX) < 0) {
		int e = errno;

		close(*fd);
		*fd = -1;
		return -e;
	}
	held_lock = *fd;
	return 0;
}

/* --- children: who they are, how to stop them --- */

/* a direct child's full name when entry belongs to self; 0 = not a child */
static bool is_child(const char *self, const char *entry)
{
	size_t n = strlen(self);
	char parent[88];

	if (strncmp(entry, self, n) || entry[n] != '.' || !entry[n + 1] || strchr(entry + n + 1, '.'))
		return false;
	return !juno_cell_parent(entry, parent, sizeof parent) && !strcmp(parent, self);
}

static int list_children(const char *self, bool runtime, char ***out, int *count)
{
	char rb[PB], db[PB];
	DIR *dir;
	struct dirent *e;

	*out = NULL;
	*count = 0;
	if (bases(rb, db))
		return -EINVAL;
	dir = opendir(runtime ? rb : db);
	if (!dir)
		return 0;
	while ((e = readdir(dir))) {
		if (e->d_name[0] == '.' || !juno_valid_name(e->d_name) || !is_child(self, e->d_name))
			continue;
		if (juno_append(out, count, strdup(e->d_name)))
			break;
	}
	closedir(dir);
	return 0;
}

static void free_names(char **v, int n)
{
	for (int i = 0; i < n; i++)
		free(v[i]);
	free(v);
}

static bool running(const char *full) { return juno_cell_running(full); }

static void wait_stopped(const char *full, int ms)
{
	for (uint64_t end = juno_now_ms() + ms; running(full) && juno_now_ms() < end;)
		usleep(20000);
}

void juno_deleg_reap(const char *name, int grace_s)
{
	char **v;
	int n;

	list_children(name, false, &v, &n);
	for (int i = 0; i < n; i++) {
		if (running(v[i]))
			juno_cell_stop_nowait(v[i], grace_s);
	}
	for (int i = 0; i < n; i++) {
		wait_stopped(v[i], grace_s * 1000 + STOP_WAIT_MS);
		juno_cell_remove(v[i], 1);
	}
	free_names(v, n);
}

void juno_deleg_sweep(const char *name) { juno_deleg_reap(name, 0); }

void juno_deleg_watch_free(struct juno_deleg_watch *w)
{
	free_names(w->names, w->n);
	w->names = NULL;
	w->n = 0;
}

void juno_deleg_poll(const char *name, struct juno_deleg_watch *w,
	void (*cb)(void *ud, const char *event, const char *child, int pid, int status), void *ud)
{
	char **now;
	int n, nw = 0;
	char **keep = NULL;
	size_t pl = strlen(name) + 1;

	list_children(name, true, &now, &n);
	for (int i = 0; i < n; i++) {
		bool known = false;

		if (!running(now[i])) {
			free(now[i]);
			continue;
		}
		for (int j = 0; j < w->n; j++)
			known |= !strcmp(w->names[j], now[i]);
		if (!known) {
			char rdir[PB], ddir[PB], path[PB + 8], val[32];
			int pid = 0;

			juno_dirs(now[i], rdir, ddir, PB);
			snprintf(path, sizeof path, "%s/status", rdir);
			if (!ctl_state_value(path, "pid", val, sizeof val))
				pid = atoi(val);
			cb(ud, "child_started", now[i] + pl, pid, 0);
		}
		juno_append(&keep, &nw, now[i]);
	}
	free(now);
	for (int j = 0; j < w->n; j++) {
		bool still = false;

		for (int i = 0; i < nw; i++)
			still |= !strcmp(keep[i], w->names[j]);
		if (!still) {
			char rdir[PB], ddir[PB], path[PB + 8], val[32];
			int status = 0;

			juno_dirs(w->names[j], rdir, ddir, PB);
			snprintf(path, sizeof path, "%s/last", ddir);
			if (!ctl_state_value(path, "exit", val, sizeof val))
				status = atoi(val);
			cb(ud, "child_exited", w->names[j] + pl, 0, status);
		}
	}
	free_names(w->names, w->n);
	w->names = keep;
	w->n = nw;
}

/* --- the broker's replies --- */

static void head(struct jbuf *b, long long id, int ok)
{
	jb_raw(b, "{\"id\":");
	jb_int(b, id);
	jb_raw(b, ok ? ",\"ok\":true" : ",\"ok\":false");
}

static void send_b(int fd, struct jbuf *b)
{
	if (!b->err)
		ctl_send_frame(fd, b->p, b->len, NULL, 0);
	jb_free(b);
}

static void r_ok(int fd, long long id, const char *fields)
{
	struct jbuf b = { 0 };

	head(&b, id, 1);
	if (fields && *fields) {
		jb_raw(&b, ",");
		jb_raw(&b, fields);
	}
	jb_raw(&b, "}");
	send_b(fd, &b);
}

static void r_code(int fd, long long id, const char *code, const char *msg)
{
	struct jbuf b = { 0 };

	head(&b, id, 0);
	jb_raw(&b, ",\"err\":{\"code\":");
	jb_str(&b, code, strlen(code));
	jb_raw(&b, ",\"msg\":");
	jb_str(&b, msg ? msg : "", msg ? strlen(msg) : 0);
	jb_raw(&b, "}}");
	send_b(fd, &b);
}

static void r_rc(int fd, long long id, int rc)
{
	r_code(fd, id, juno_err_code(rc < 0 ? -rc : rc), juno_error());
}

static void r_noent(int fd, long long id) { r_code(fd, id, "ENOENT", "no such cell"); }

/* --- request handling (a forked helper per request) --- */

struct req {
	int fd, nfds;
	const int *fds;
	long long id;
	const char *self, *op, *body;
	size_t len;
	const struct json *frame;
	const juno_spec *spec;
	char full[96];
};

static bool owned(const struct req *q, const char *full)
{
	char parent[88];

	return !juno_cell_parent(full, parent, sizeof parent) && !strcmp(parent, q->self);
}

/* the child the request names, or answer ENOENT */
static bool target(struct req *q)
{
	const char *n = json_get_str(q->frame, "name");

	if (!short_ok(n) || snprintf(q->full, sizeof q->full, "%s.%s", q->self, n) >= (int)sizeof q->full ||
	    !owned(q, q->full)) {
		r_noent(q->fd, q->id);
		return false;
	}
	return true;
}

static void op_status(struct req *q)
{
	char text[1024], *save, *line;
	struct jbuf b = { 0 };
	int rc = juno_cell_status(q->full, text, sizeof text);

	if (rc < 0) {
		r_rc(q->fd, q->id, rc);
		return;
	}
	for (line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		char *eq = strchr(line, '=');

		if (!eq)
			continue;
		*eq = 0;
		jb_raw(&b, b.len ? ",\"" : "\"");
		jb_raw(&b, line);
		jb_raw(&b, "\":");
		if (!strcmp(line, "state"))
			jb_str(&b, eq + 1, strlen(eq + 1));
		else
			jb_int(&b, atoll(eq + 1));
	}
	r_ok(q->fd, q->id, b.err ? NULL : b.p);
	jb_free(&b);
}

static void op_stop(struct req *q)
{
	long long grace = 10000;
	int rc;

	if (json_get(q->frame, "grace_ms") && (!json_get_int(q->frame, "grace_ms", &grace) || grace < 0 || grace > 3600000)) {
		r_code(q->fd, q->id, "EINVAL", "grace_ms must be an integer in 0..3600000");
		return;
	}
	rc = juno_cell_stop(q->full, (int)((grace + 999) / 1000));
	if (rc < 0)
		r_rc(q->fd, q->id, rc);
	else
		r_ok(q->fd, q->id, NULL);
}

static void op_kill(struct req *q)
{
	long long sig;
	int rc;

	if (!json_get_int(q->frame, "sig", &sig) || sig < 1 || sig > 64) {
		r_code(q->fd, q->id, "EINVAL", "sig must be an integer in 1..64");
		return;
	}
	rc = juno_cell_signal(q->full, (int)sig);
	if (rc < 0)
		r_rc(q->fd, q->id, rc);
	else
		r_ok(q->fd, q->id, NULL);
}

static void op_remove(struct req *q)
{
	const struct json *f = json_get(q->frame, "force");
	int rc = juno_cell_remove(q->full, f && f->type == JSON_BOOL && f->b);

	if (rc < 0)
		r_rc(q->fd, q->id, rc);
	else
		r_ok(q->fd, q->id, NULL);
}

struct listctx { const char *self; struct jbuf b; int n; };

static void list_row(const char *name, const char *state, int pid, long up, int restarts, const char *parent, void *ud)
{
	struct listctx *l = ud;
	size_t sl = strlen(l->self);

	if (strcmp(parent, l->self) || strncmp(name, l->self, sl) || name[sl] != '.')
		return;
	jb_raw(&l->b, l->n++ ? ",{\"name\":" : "{\"name\":");
	jb_str(&l->b, name + sl + 1, strlen(name + sl + 1));
	jb_raw(&l->b, ",\"state\":");
	jb_str(&l->b, state, strlen(state));
	jb_raw(&l->b, ",\"pid\":");
	jb_int(&l->b, pid);
	jb_raw(&l->b, ",\"uptime\":");
	jb_int(&l->b, up);
	jb_raw(&l->b, ",\"restarts\":");
	jb_int(&l->b, restarts);
	jb_raw(&l->b, "}");
}

static void op_list(struct req *q)
{
	struct listctx l = { .self = q->self };
	struct jbuf out = { 0 };

	jb_raw(&l.b, "");
	juno_list_ex(list_row, &l);
	jb_raw(&out, "\"cells\":[");
	jb_raw(&out, l.b.p ? l.b.p : "");
	jb_raw(&out, "]");
	r_ok(q->fd, q->id, out.err || l.b.err ? NULL : out.p);
	jb_free(&l.b);
	jb_free(&out);
}

static void started_reply(struct req *q, const char *short_name)
{
	char text[512], *p;
	struct jbuf b = { 0 };
	int pid = 0, sup = 0;

	if (juno_cell_status(q->full, text, sizeof text) == 0) {
		if ((p = strstr(text, "pid=")))
			pid = atoi(p + 4);
		if ((p = strstr(text, "supervisor=")))
			sup = atoi(p + 11);
	}
	jb_raw(&b, "\"name\":");
	jb_str(&b, short_name, strlen(short_name));
	jb_raw(&b, ",\"pid\":");
	jb_int(&b, pid);
	jb_raw(&b, ",\"supervisor\":");
	jb_int(&b, sup);
	r_ok(q->fd, q->id, b.err ? NULL : b.p);
	jb_free(&b);
}

/* a name for a new child: valid, and not taken by a running cell or by one that is not ours */
static bool new_name(struct req *q, const char *n)
{
	char rdir[PB], ddir[PB];

	if (!short_ok(n) || snprintf(q->full, sizeof q->full, "%s.%s", q->self, n) >= (int)sizeof q->full ||
	    !juno_valid_name(q->full)) {
		r_code(q->fd, q->id, "EINVAL", "name must be 1 to 40 of [A-Za-z0-9_-] and short enough for the cell name");
		return false;
	}
	juno_dirs(q->full, rdir, ddir, PB);
	if (access(ddir, F_OK) == 0 && (!owned(q, q->full) || running(q->full))) {
		r_code(q->fd, q->id, "EEXIST", "that name is in use");
		return false;
	}
	return true;
}

static void op_start(struct req *q)
{
	const char *n = json_get_str(q->frame, "name"), *text = json_get_str(q->frame, "spec");
	juno_spec *child = NULL;
	char key[64];
	int rc, lock = -1;

	if (!new_name(q, n))
		return;
	rc = build_child(q->spec, q->self, q->full, text, &child, key, sizeof key);
	if (rc) {
		r_rc(q->fd, q->id, rc);
		return;
	}
	rc = quota_lock(&lock);
	if (!rc)
		rc = quota_check(q->self, q->full, child);
	if (!rc)
		rc = juno_run_named(child, q->full, 1);
	if (lock >= 0)
		close(lock);
	held_lock = -1;
	juno_spec_free(child);
	if (rc < 0)
		r_rc(q->fd, q->id, rc);
	else
		started_reply(q, n);
}

struct fork_ctx { char **argv; };

static int fork_adjust(juno_spec *s, int *detach, void *ud)
{
	struct fork_ctx *f = ud;

	(void)detach;
	return f->argv ? juno_spec_set_argv(s, f->argv) : 0;
}

static void op_fork(struct req *q)
{
	const char *tag = json_get_str(q->frame, "tag"), *nn = json_get_str(q->frame, "new");
	const struct json *argv = json_get(q->frame, "argv");
	char src[96], dst[96];
	struct fork_ctx fc = { 0 };
	juno_spec *ss = NULL;
	int rc, lock = -1, argc = 0;

	if (!tag || !target(q))
		return;
	snprintf(src, sizeof src, "%s", q->full);
	if (!new_name(q, nn))
		return;
	snprintf(dst, sizeof dst, "%s", q->full);
	if (argv && argv->type == JSON_ARR) {
		for (const struct json *a = argv->child; a; a = a->next) {
			if (a->type != JSON_STR || juno_append(&fc.argv, &argc, strdup(a->s))) {
				r_code(q->fd, q->id, "EINVAL", "argv must be an array of strings");
				goto out;
			}
		}
	}
	rc = load_spec_of(src, &ss);
	if (!rc)
		rc = quota_lock(&lock);
	if (!rc)
		rc = quota_check(q->self, dst, ss);
	if (!rc)
		rc = juno_fork(src, tag, dst, 1, fork_adjust, &fc);
	if (lock >= 0)
		close(lock);
	if (rc < 0)
		r_rc(q->fd, q->id, rc);
	else
		started_reply(q, nn);
out:
	juno_spec_free(ss);
	for (int i = 0; i < argc; i++)
		free(fc.argv[i]);
	free(fc.argv);
}

static void op_snapshot(struct req *q)
{
	const char *tag = json_get_str(q->frame, "tag");
	uint64_t size = 0;
	char f[48];
	int rc;

	if (!tag) {
		r_code(q->fd, q->id, "EINVAL", "tag is required");
		return;
	}
	rc = juno_snapshot(q->full, tag, &size);
	if (rc < 0) {
		r_rc(q->fd, q->id, rc);
		return;
	}
	snprintf(f, sizeof f, "\"size\":%llu", (unsigned long long)size);
	r_ok(q->fd, q->id, f);
}

static void op_tagged(struct req *q, int kind)
{
	const char *tag = json_get_str(q->frame, "tag");
	int rc;

	if (!tag) {
		r_code(q->fd, q->id, "EINVAL", "tag is required");
		return;
	}
	rc = kind == 0 ? juno_restore(q->full, tag) : juno_snapshot_remove(q->full, tag);
	if (rc < 0)
		r_rc(q->fd, q->id, rc);
	else
		r_ok(q->fd, q->id, NULL);
}

static void snap_row(const struct juno_snapshot_info *i, void *ud)
{
	struct jbuf *b = ud;

	jb_raw(b, b->len ? ",{\"tag\":" : "{\"tag\":");
	jb_str(b, i->tag, strlen(i->tag));
	jb_raw(b, ",\"created\":");
	jb_int(b, i->created);
	jb_raw(b, ",\"size\":");
	jb_int(b, (long long)i->size);
	jb_raw(b, ",\"spec_hash\":");
	jb_str(b, i->spec_hash, strlen(i->spec_hash));
	jb_raw(b, ",\"include\":[");
	for (int k = 0; k < i->ninclude; k++) {
		if (k)
			jb_raw(b, ",");
		jb_str(b, i->include[k], strlen(i->include[k]));
	}
	jb_raw(b, "]}");
}

static void op_snapshots(struct req *q)
{
	struct jbuf rows = { 0 }, out = { 0 };
	int rc = juno_snapshot_list(q->full, snap_row, &rows);

	if (rc < 0) {
		r_rc(q->fd, q->id, rc);
	} else {
		jb_raw(&out, "\"snapshots\":[");
		jb_raw(&out, rows.p ? rows.p : "");
		jb_raw(&out, "]");
		r_ok(q->fd, q->id, rows.err || out.err ? NULL : out.p);
	}
	jb_free(&rows);
	jb_free(&out);
}

/* exec and exec_tty: the child's own supervisor does the work (its exec policy included); this relays
 * the frames and the passed descriptors */
static void op_exec(struct req *q, bool tty)
{
	int up = ctl_v1_connect(q->full), expect = tty ? 2 : 1;

	if (up < 0) {
		r_rc(q->fd, q->id, up);
		return;
	}
	if (ctl_send_frame(up, q->body, q->len, q->fds, q->nfds) < 0) {
		r_code(q->fd, q->id, "EPIPE", "cell is not running");
		close(up);
		return;
	}
	for (int i = 0; i < expect; i++) {
		struct json *rep = NULL;
		char *b = NULL;
		size_t bl = 0;
		int rfd = -1, ok;
		static const struct json_limits lim = { .depth = 6, .size = 1 << 20, .nodes = 4096 };
		char err[64];

		if (ctl_read_frame(up, &b, &bl, &rfd) < 0)
			break;
		ok = json_parse(b, bl, &lim, &rep, err, sizeof err) == 0 && json_get(rep, "ok") && json_get(rep, "ok")->b;
		ctl_send_frame(q->fd, b, bl, rfd >= 0 ? &rfd : NULL, rfd >= 0);
		if (rfd >= 0)
			close(rfd);
		free(b);
		json_free(rep);
		if (!ok)
			break;
	}
	close(up);
}

static void relay_stream(int up, int fd)
{
	for (;;) {
		struct pollfd p[2] = { { up, POLLIN, 0 }, { fd, POLLIN, 0 } };
		char *b;
		size_t bl;

		if (poll(p, 2, -1) < 0 && errno != EINTR)
			return;
		if (p[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			int rc;

			if (ctl_read_frame(up, &b, &bl, NULL) < 0)
				return;
			rc = ctl_send_frame(fd, b, bl, NULL, 0);
			free(b);
			if (rc < 0)
				return;
		}
		if (p[1].revents) {
			char c;
			ssize_t n = recv(fd, &c, 1, MSG_DONTWAIT);

			if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR))
				return;
		}
	}
}

static void op_subscribe(struct req *q)
{
	int up = ctl_v1_connect(q->full);
	char *b;
	size_t bl;

	if (up < 0) {
		r_rc(q->fd, q->id, up);
		return;
	}
	if (ctl_send_frame(up, q->body, q->len, NULL, 0) < 0 || ctl_read_frame(up, &b, &bl, NULL) < 0) {
		close(up);
		r_code(q->fd, q->id, "EPIPE", "cell is not running");
		return;
	}
	ctl_send_frame(q->fd, b, bl, NULL, 0);
	free(b);
	relay_stream(up, q->fd);
	close(up);
}

static int send_chunk(int fd, const char *buf, size_t n)
{
	uint32_t l = n;

	return send(fd, &l, 4, MSG_NOSIGNAL) == 4 && send(fd, buf, n, MSG_NOSIGNAL) == (ssize_t)n ? 0 : -1;
}

/* the log of a child, as chunks; a follower waits for more until the child is gone or the client leaves */
static void op_logs(struct req *q)
{
	const struct json *f = json_get(q->frame, "follow");
	bool follow = f && f->type == JSON_BOOL && f->b;
	char rdir[PB], ddir[PB], path[PB + 8], buf[4096];
	uint32_t end = 0;
	int lf, drained = 0;

	if (f && f->type != JSON_BOOL) {
		r_code(q->fd, q->id, "EINVAL", "follow must be a boolean");
		return;
	}
	juno_dirs(q->full, rdir, ddir, PB);
	snprintf(path, sizeof path, "%s/log", ddir);
	lf = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	r_ok(q->fd, q->id, "\"stream\":\"chunks\"");
	while (lf >= 0) {
		ssize_t got = read(lf, buf, sizeof buf);
		char probe;

		if (got > 0) {
			if (send_chunk(q->fd, buf, got) < 0)
				_exit(0);
			continue;
		}
		if (!follow || drained)
			break;
		if (recv(q->fd, &probe, 1, MSG_PEEK | MSG_DONTWAIT) == 0)
			_exit(0);
		if (!running(q->full)) {	/* one last read for what was written before it ended */
			drained = 1;
			continue;
		}
		usleep(50000);
	}
	send(q->fd, &end, 4, MSG_NOSIGNAL);
	if (lf >= 0)
		close(lf);
}

void juno_deleg_serve(const juno_spec *self, const char *name, int fd, const char *body, size_t len,
	const int *fds, int nfds)
{
	static const struct json_limits limits = { .depth = 6, .size = REQUEST_MAX, .nodes = 512 };
	struct json *frame = NULL;
	struct req q = { .fd = fd, .nfds = nfds, .fds = fds, .self = name, .body = body, .len = len, .spec = self };
	char err[96];
	long long id = 0;
	const char *op;

	unsetenv(JUNO_BROKER_ENV);	/* the host side never speaks to a broker */
	fcntl(fd, F_SETFL, 0);
	if (json_parse(body, len, &limits, &frame, err, sizeof err) < 0 || frame->type != JSON_OBJ) {
		r_code(fd, 0, "BAD_FRAME", "frame must be a JSON object");
		_exit(0);
	}
	q.frame = frame;
	json_get_int(frame, "id", &id);
	q.id = id;
	op = json_get_str(frame, "op");
	if (!op) {
		r_code(fd, id, "BAD_FRAME", "request needs an op");
		_exit(0);
	}

	if (!strcmp(op, "list")) {
		op_list(&q);
	} else if (!strcmp(op, "start")) {
		op_start(&q);
	} else if (!strcmp(op, "fork")) {
		op_fork(&q);
	} else if (!strcmp(op, "status") || !strcmp(op, "stop") || !strcmp(op, "kill") || !strcmp(op, "remove") ||
		   !strcmp(op, "exec") || !strcmp(op, "exec_tty") || !strcmp(op, "logs") || !strcmp(op, "subscribe") ||
		   !strcmp(op, "snapshot") || !strcmp(op, "snapshots") || !strcmp(op, "snapshot_rm") ||
		   !strcmp(op, "restore")) {
		if (!target(&q))
			_exit(0);
		if (!strcmp(op, "status"))
			op_status(&q);
		else if (!strcmp(op, "stop"))
			op_stop(&q);
		else if (!strcmp(op, "kill"))
			op_kill(&q);
		else if (!strcmp(op, "remove"))
			op_remove(&q);
		else if (!strcmp(op, "exec") || !strcmp(op, "exec_tty"))
			op_exec(&q, op[4] != 0);
		else if (!strcmp(op, "logs"))
			op_logs(&q);
		else if (!strcmp(op, "subscribe"))
			op_subscribe(&q);
		else if (!strcmp(op, "snapshot"))
			op_snapshot(&q);
		else if (!strcmp(op, "snapshots"))
			op_snapshots(&q);
		else if (!strcmp(op, "snapshot_rm"))
			op_tagged(&q, 1);
		else
			op_tagged(&q, 0);
	} else {
		r_code(fd, id, "UNKNOWN_OP", "unknown op");
	}
	json_free(frame);
	_exit(0);
}
