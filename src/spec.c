/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "internal.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <strings.h>

#define DEFAULT_MAX_RESTARTS 10
#define MAX_HOSTNAME_LEN 64
#define MAX_APPARMOR_LEN 255
#define MAX_NAME_LEN 64
#define MAX_ID 65535
#define MAX_PORT 65535
#define MAX_PROXY_ENTRY_LEN 200
#define NUM_CAPS 64
#define MIN_CELL_FD 3

juno_spec *juno_spec_new(void)
{
	juno_spec *spec = calloc(1, sizeof *spec);

	if (!spec)
		return NULL;
	strcpy(spec->backend, "ns");
	spec->root_kind = JUNO_ROOT_HOST_RO;
	spec->net = JUNO_NET_NONE;
	spec->stdio[0] = spec->stdio[1] = spec->stdio[2] = -1;
	spec->max_restarts = DEFAULT_MAX_RESTARTS;
	return spec;
}

static void free_strv(char **list)
{
	for (char **entry = list; entry && *entry; entry++)
		free(*entry);
	free(list);
}

void juno_spec_free(juno_spec *spec)
{
	if (!spec)
		return;
	free(spec->root_path);
	free(spec->image);
	free_strv(spec->layers);
	for (int i = 0; i < spec->nmounts; i++) {
		free(spec->mounts[i].src);
		free(spec->mounts[i].dst);
		free(spec->mounts[i].lower);
	}
	free(spec->mounts);
	for (int i = 0; i < spec->nll; i++)
		free(spec->ll[i].path);
	free(spec->ll);
	free_strv(spec->argv);
	free_strv(spec->env);
	free_strv(spec->pubs);
	free_strv(spec->egress_deny);
	free_strv(spec->egress_allow);
	free_strv(spec->proxy_allow);
	free_strv(spec->routes);
	free_strv(spec->route_hdrs);
	free(spec->secret_source);
	free(spec->netname);
	juno_policy_free(spec->policy);
	free(spec->preset_used);
	free_strv(spec->snap_inc);
	free(spec->cwd);
	free(spec->hostname);
	free(spec->apparmor);
	free(spec->fds);
	free(spec->parent);
	free(spec->seccomp_nrs);
	free(spec->seccomp_nrs32);
	free(spec->seccomp_path);
	for (int i = 0; i < QO_MAX; i++)
		free(spec->qemu_opt[i]);
	free(spec);
}

/* Replace *dst with a copy of value. */
static int replace_string(char **dst, const char *value)
{
	char *copy = strdup(value);

	if (!copy)
		return -ENOMEM;
	free(*dst);
	*dst = copy;
	return 0;
}

const char *juno_spec_backend(const juno_spec *spec) { return spec->backend; }

int juno_spec_net(const juno_spec *spec) { return spec->net; }

const char *juno_spec_cwd(const juno_spec *spec) { return spec->cwd; }

const char *juno_spec_hostname(const juno_spec *spec) { return spec->hostname; }

const char *juno_spec_env_at(const juno_spec *spec, int i)
{
	return i >= 0 && i < spec->nenv ? spec->env[i] : NULL;
}

int juno_spec_set_backend(juno_spec *spec, const char *name)
{
	if (name && strcmp(name, "ns") && strcmp(name, "qemu") && strcmp(name, "docker")) {
		juno_seterr("unknown backend '%s' (ns, qemu or docker)", name);
		return -EINVAL;
	}
	if (!name || strlen(name) >= sizeof spec->backend)
		return -EINVAL;
	strcpy(spec->backend, name);
	return 0;
}

#define TOO_LONG(str) ((str) && strlen(str) > JUNO_MAX_VALUE)

int juno_spec_set_root(juno_spec *spec, int kind, const char *path)
{
	if (TOO_LONG(path))
		return -E2BIG;
	if (kind < JUNO_ROOT_HOST_RO || kind > JUNO_ROOT_IMAGE)
		return -EINVAL;
	if (kind == JUNO_ROOT_IMAGE) {
		if (!path || !juno_image_name_ok(path))
			return -EINVAL;
		spec->root_kind = kind;
		free(spec->root_path);
		spec->root_path = NULL;
		return replace_string(&spec->image, path);
	}
	if (kind == JUNO_ROOT_DIR && (!path || path[0] == 0))
		return -EINVAL;
	if (path && !path[0])
		path = NULL;

	spec->root_kind = kind;
	free(spec->image);
	spec->image = NULL;
	if (!path) {
		free(spec->root_path);
		spec->root_path = NULL;
		return 0;
	}
	return replace_string(&spec->root_path, path);
}

int juno_spec_add_layer(juno_spec *spec, const char *lower)
{
	char *copy;

	if (TOO_LONG(lower))
		return -E2BIG;
	copy = lower ? strdup(lower) : NULL;
	if (!copy)
		return -ENOMEM;
	return juno_append(&spec->layers, &spec->nlayers, copy) ? -ENOMEM : 0;
}

int juno_spec_add_mount(juno_spec *spec, int kind, const char *src, const char *dst, unsigned flags)
{
	struct juno_mount *grown, *mount;

	if (TOO_LONG(src) || TOO_LONG(dst))
		return -E2BIG;
	if (kind < JUNO_MOUNT_BIND || kind > JUNO_MOUNT_COW || !dst || dst[0] != '/')
		return -EINVAL;
	if (kind == JUNO_MOUNT_BIND && !src)
		return -EINVAL;

	grown = realloc(spec->mounts, sizeof *grown * (spec->nmounts + 1));
	if (!grown)
		return -ENOMEM;
	spec->mounts = grown;

	mount = &grown[spec->nmounts];
	mount->kind = kind;
	mount->flags = flags;
	mount->src = src ? strdup(src) : NULL;
	mount->dst = strdup(dst);
	mount->lower = NULL;
	if (!mount->dst || (src && !mount->src)) {
		free(mount->src);
		free(mount->dst);
		return -ENOMEM;
	}
	spec->nmounts++;
	return 0;
}

int juno_spec_add_device(juno_spec *spec, const char *path)
{
	struct stat st;

	if (!path || path[0] != '/' || strchr(path, '\n')) {
		juno_seterr("device: want an absolute path");
		return -EINVAL;
	}
	if (stat(path, &st) < 0) {
		int rc = -errno;

		juno_seterr("device: %s: %s", path, strerror(errno));
		return rc;
	}
	if (!S_ISBLK(st.st_mode) && !S_ISCHR(st.st_mode)) {
		juno_seterr("device: %s is not a device node", path);
		return -ENOTBLK;
	}
	return juno_spec_add_mount(spec, JUNO_MOUNT_BIND, path, path, JUNO_MNT_DEVICE);
}

int juno_spec_add_cow(juno_spec *spec, const char *lower, const char *dst, const char *upper)
{
	int rc;

	/* lower may hold several layers, topmost first, separated by ':' */
	if (!lower || lower[0] != '/' || TOO_LONG(lower) || (upper && upper[0] != '/') ||
	    (upper && strpbrk(upper, ",:")) || strchr(lower, ','))
		return -EINVAL;
	for (const char *p = lower; (p = strchr(p, ':')); p++) {
		if (p[1] != '/')
			return -EINVAL;
	}
	rc = juno_spec_add_mount(spec, JUNO_MOUNT_COW, upper, dst, 0);
	if (rc)
		return rc;
	spec->mounts[spec->nmounts - 1].lower = strdup(lower);
	if (!spec->mounts[spec->nmounts - 1].lower)
		return -ENOMEM;
	return 0;
}

int juno_spec_add_mask(juno_spec *spec, const char *path, unsigned flags)
{
	if (!path || path[0] != '/' || !strcmp(path, "/"))
		return -EINVAL;
	return juno_spec_add_mount(spec, JUNO_MOUNT_MASK, NULL, path, flags & JUNO_MASK_OPTIONAL ? JUNO_MNT_OPT : 0);
}

/* Take the masks back out (the sh dry-run print drops the keys the qemu backend refuses). */
void juno_spec_clear_masks(juno_spec *spec)
{
	int out = 0;

	for (int i = 0; i < spec->nmounts; i++) {
		if (spec->mounts[i].kind == JUNO_MOUNT_MASK) {
			free(spec->mounts[i].dst);
			continue;
		}
		spec->mounts[out++] = spec->mounts[i];
	}
	spec->nmounts = out;
}

/* Turn every cow mount into a plain read-write bind (same, for the sh dry-run print). */
void juno_spec_uncow(juno_spec *spec)
{
	for (int i = 0; i < spec->nmounts; i++) {
		if (spec->mounts[i].kind != JUNO_MOUNT_COW)
			continue;
		spec->mounts[i].kind = JUNO_MOUNT_BIND;
		free(spec->mounts[i].src);	/* the upper is not part of a plain bind */
		spec->mounts[i].src = strdup(spec->mounts[i].lower);
	}
}

int juno_spec_set_net(juno_spec *spec, int mode, const char *name)
{
	if (mode < JUNO_NET_NONE || mode > JUNO_NET_NAT)
		return -EINVAL;

	spec->nat_host = spec->nat_lan = false;
	if (mode == JUNO_NET_NAT && name) {
		if (!strcmp(name, "host"))
			spec->nat_host = spec->nat_lan = true;	/* the gateway reaches the host; implies lan */
		else if (!strcmp(name, "lan"))
			spec->nat_lan = true;
		else
			return -EINVAL;
	}
	if (mode == JUNO_NET_SHARED) {
		if (!juno_valid_name(name))
			return -EINVAL;
		free(spec->netname);
		spec->netname = strdup(name);
		if (!spec->netname)
			return -ENOMEM;
	}
	spec->net = mode;
	return 0;
}

int juno_spec_set_limit(juno_spec *spec, int which, uint64_t value)
{
	if (which <= 0 || which >= JUNO_LIMIT_MAX)
		return -EINVAL;
	spec->limit[which] = value;
	spec->limit_set[which] = true;
	return 0;
}

void juno_spec_clear_limits(juno_spec *spec)
{
	memset(spec->limit, 0, sizeof spec->limit);
	memset(spec->limit_set, 0, sizeof spec->limit_set);
}

int juno_spec_set_seccomp(juno_spec *spec, int profile)
{
	if (profile < JUNO_SECCOMP_DEFAULT || profile > JUNO_SECCOMP_ABI)
		return -EINVAL;
	spec->seccomp = profile;
	return 0;
}

int juno_spec_keep_cap(juno_spec *spec, int cap)
{
	if (cap < 0 || cap >= NUM_CAPS)
		return -EINVAL;
	spec->keepcaps |= 1ull << cap;
	return 0;
}

int juno_spec_add_landlock(juno_spec *spec, const char *path, unsigned access)
{
	struct juno_ll *grown, *rule;

	if (TOO_LONG(path))
		return -E2BIG;
	if (!path || !(access & (JUNO_LL_READ | JUNO_LL_WRITE)))
		return -EINVAL;

	grown = realloc(spec->ll, sizeof *grown * (spec->nll + 1));
	if (!grown)
		return -ENOMEM;
	spec->ll = grown;

	rule = &grown[spec->nll];
	rule->path = strdup(path);
	if (!rule->path)
		return -ENOMEM;
	rule->access = access;
	spec->nll++;
	return 0;
}

/* Take the Landlock rules back out (the sh sugar adds them for ns; the qemu backend refuses them). */
void juno_spec_clear_landlock(juno_spec *spec)
{
	for (int i = 0; i < spec->nll; i++)
		free(spec->ll[i].path);
	free(spec->ll);
	spec->ll = NULL;
	spec->nll = 0;
}

/* Deep copy of a string array into a NULL-terminated list; 0 on success. */
static int copy_strv(char ***out, char *const *list, int count)
{
	char **copy = NULL;
	int copied = 0;

	for (int i = 0; i < count; i++) {
		char *entry = strdup(list[i]);

		if (!entry || juno_append(&copy, &copied, entry)) {
			free_strv(copy);
			return -ENOMEM;
		}
	}
	*out = copy;
	return 0;
}

int juno_spec_set_argv(juno_spec *spec, char *const argv[])
{
	int count = 0;
	char **copy;

	for (int i = 0; argv && argv[i]; i++) {
		if (TOO_LONG(argv[i]))
			return -E2BIG;
	}
	if (!argv || !argv[0])
		return -EINVAL;

	while (argv[count])
		count++;
	if (copy_strv(&copy, argv, count))
		return -ENOMEM;
	free_strv(spec->argv);
	spec->argv = copy;
	return 0;
}

int juno_spec_set_env(juno_spec *spec, const char *name, const char *value)
{
	size_t name_len;
	char *entry;

	if (TOO_LONG(name) || TOO_LONG(value))
		return -E2BIG;
	if (!name || !*name || strchr(name, '=') || !value)
		return -EINVAL;

	name_len = strlen(name);
	entry = malloc(name_len + strlen(value) + 2);
	if (!entry)
		return -ENOMEM;
	sprintf(entry, "%s=%s", name, value);

	for (int i = 0; i < spec->nenv; i++) {
		if (!strncmp(spec->env[i], name, name_len) && spec->env[i][name_len] == '=') {
			free(spec->env[i]);
			spec->env[i] = entry;
			return 0;
		}
	}
	return juno_append(&spec->env, &spec->nenv, entry) ? -ENOMEM : 0;
}

int juno_spec_set_cwd(juno_spec *spec, const char *path)
{
	if (TOO_LONG(path))
		return -E2BIG;
	if (!path || path[0] != '/')
		return -EINVAL;
	return replace_string(&spec->cwd, path);
}

int juno_spec_set_hostname(juno_spec *spec, const char *name)
{
	if (!name || !*name || strlen(name) > MAX_HOSTNAME_LEN)
		return -EINVAL;
	return replace_string(&spec->hostname, name);
}

/* A profile name is written to the exec attribute in one line: 1..255 bytes, no whitespace. */
int juno_apparmor_profile_valid(const char *profile)
{
	size_t len;

	if (!profile)	/* clearing the switch */
		return 1;
	len = strlen(profile);
	if (!len || len > MAX_APPARMOR_LEN)
		return 0;
	for (size_t i = 0; i < len; i++)
		if (isspace((unsigned char)profile[i]))
			return 0;
	return 1;
}

int juno_spec_set_apparmor(juno_spec *spec, const char *profile, unsigned flags)
{
	if (flags & ~JUNO_APPARMOR_OPTIONAL)
		return -EINVAL;
	if (!juno_apparmor_profile_valid(profile)) {
		juno_seterr("apparmor profile must be 1 to %u characters without whitespace",
			    (unsigned)MAX_APPARMOR_LEN);
		return -EINVAL;
	}
	spec->apparmor_opt = !!(flags & JUNO_APPARMOR_OPTIONAL);
	if (!profile) {
		free(spec->apparmor);
		spec->apparmor = NULL;
		return 0;
	}
	return replace_string(&spec->apparmor, profile);
}

int juno_spec_set_stdio(juno_spec *spec, int in, int out, int err)
{
	spec->stdio[0] = in;
	spec->stdio[1] = out;
	spec->stdio[2] = err;
	return 0;
}

int juno_spec_pass_fd(juno_spec *spec, int host_fd, int cell_fd)
{
	struct juno_fdmap *grown;

	if (host_fd < 0 || cell_fd < MIN_CELL_FD)
		return -EINVAL;
	for (int i = 0; i < spec->nfds; i++) {
		if (spec->fds[i].dst == cell_fd)
			return -EEXIST;
	}

	grown = realloc(spec->fds, sizeof *grown * (spec->nfds + 1));
	if (!grown)
		return -ENOMEM;
	spec->fds = grown;
	grown[spec->nfds].src = host_fd;
	grown[spec->nfds].dst = cell_fd;
	spec->nfds++;
	return 0;
}

int juno_spec_set_init(juno_spec *spec, int mode)
{
	if (mode != JUNO_INIT_TINY && mode != JUNO_INIT_NONE)
		return -EINVAL;
	spec->init = mode;
	return 0;
}

/* indexed by capability number */
static const char *const cap_names[] = {
	"chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill",
	"setgid", "setuid", "setpcap", "linux_immutable", "net_bind_service",
	"net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
	"sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
	"sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time",
	"sys_tty_config", "mknod", "lease", "audit_write", "audit_control",
	"setfcap", "mac_override", "mac_admin", "syslog", "wake_alarm",
	"block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
};

/* "net_admin", "CAP_NET_ADMIN" or a plain number */
int juno_cap_from_name(const char *name)
{
	char *end;
	long number;

	if (!name || !*name)
		return -EINVAL;
	if (!strncasecmp(name, "cap_", 4))
		name += 4;

	number = strtol(name, &end, 10);
	if (!*end)
		return (number >= 0 && number < NUM_CAPS) ? (int)number : -EINVAL;
	for (size_t i = 0; i < sizeof cap_names / sizeof *cap_names; i++) {
		if (!strcasecmp(name, cap_names[i]))
			return (int)i;
	}
	return -EINVAL;
}

int juno_spec_set_init_dumpable(juno_spec *spec, int dumpable)
{
	spec->init_nodump = !dumpable;
	spec->init_dump_set = 1;
	return 0;
}

/* Take the dumpable switch back out (the sh sugar sets it for ns; qemu refuses the key). */
void juno_spec_clear_init_dumpable(juno_spec *spec)
{
	spec->init_nodump = false;
	spec->init_dump_set = 0;
}

int juno_spec_set_nesting(juno_spec *spec, int allow)
{
	spec->nesting = !!allow;
	return 0;
}

/* "[A.B.C.D:]HOSTPORT:CELLPORT"; the bind address defaults to 127.0.0.1 */
int juno_spec_add_publish(juno_spec *spec, const char *text)
{
	unsigned a = 127, b = 0, c = 0, d = 1, host_port, cell_port;
	char trailing;
	char *copy;

	if (sscanf(text, "%u.%u.%u.%u:%u:%u%c", &a, &b, &c, &d, &host_port, &cell_port, &trailing) != 6) {
		a = 127;
		b = c = 0;
		d = 1;
		if (sscanf(text, "%u:%u%c", &host_port, &cell_port, &trailing) != 2)
			return -EINVAL;
	}
	if (a > 255 || b > 255 || c > 255 || d > 255 ||
	    !host_port || host_port > MAX_PORT || !cell_port || cell_port > MAX_PORT)
		return -EINVAL;

	copy = strdup(text);
	return (copy && !juno_append(&spec->pubs, &spec->npubs, copy)) ? 0 : -ENOMEM;
}

int juno_spec_set_restart(juno_spec *spec, int policy, int max)
{
	if (policy < JUNO_RESTART_NO || policy > JUNO_RESTART_ALWAYS || max < 0)
		return -EINVAL;
	spec->restart = policy;
	spec->max_restarts = max;
	return 0;
}

int juno_valid_name(const char *name)
{
	if (!name || !*name || strlen(name) > MAX_NAME_LEN || name[0] == '.' || name[0] == '-')
		return 0;
	for (; *name; name++) {
		int ok = (*name >= 'a' && *name <= 'z') || (*name >= 'A' && *name <= 'Z') ||
			 (*name >= '0' && *name <= '9') || *name == '-' || *name == '_' || *name == '.';

		if (!ok)
			return 0;
	}
	return 1;
}

static int dup_mounts(juno_spec *dst, const juno_spec *src)
{
	if (!src->nmounts)
		return 0;
	dst->mounts = calloc(src->nmounts, sizeof *dst->mounts);
	if (!dst->mounts)
		return -ENOMEM;
	dst->nmounts = src->nmounts;
	for (int i = 0; i < src->nmounts; i++) {
		dst->mounts[i] = src->mounts[i];
		dst->mounts[i].src = src->mounts[i].src ? strdup(src->mounts[i].src) : NULL;
		dst->mounts[i].dst = strdup(src->mounts[i].dst);
		dst->mounts[i].lower = src->mounts[i].lower ? strdup(src->mounts[i].lower) : NULL;
		if (!dst->mounts[i].dst || (src->mounts[i].src && !dst->mounts[i].src) ||
		    (src->mounts[i].lower && !dst->mounts[i].lower))
			return -ENOMEM;
	}
	return 0;
}

static int dup_landlock(juno_spec *dst, const juno_spec *src)
{
	if (!src->nll)
		return 0;
	dst->ll = calloc(src->nll, sizeof *dst->ll);
	if (!dst->ll)
		return -ENOMEM;
	dst->nll = src->nll;
	for (int i = 0; i < src->nll; i++) {
		dst->ll[i] = src->ll[i];
		dst->ll[i].path = strdup(src->ll[i].path);
		if (!dst->ll[i].path)
			return -ENOMEM;
	}
	return 0;
}

/* Deep copy of the spec itself (no text round trip, so no value can change meaning). */
juno_spec *juno_spec_dup(const juno_spec *spec)
{
	juno_spec *copy = malloc(sizeof *copy);
	int argc = 0;

	if (!copy)
		return NULL;
	*copy = *spec;
	copy->root_path = spec->root_path ? strdup(spec->root_path) : NULL;
	copy->image = spec->image ? strdup(spec->image) : NULL;
	copy->cwd = spec->cwd ? strdup(spec->cwd) : NULL;
	copy->hostname = spec->hostname ? strdup(spec->hostname) : NULL;
	copy->apparmor = spec->apparmor ? strdup(spec->apparmor) : NULL;
	copy->netname = spec->netname ? strdup(spec->netname) : NULL;
	copy->preset_used = spec->preset_used ? strdup(spec->preset_used) : NULL;
	copy->policy = spec->policy ? juno_policy_dup(spec->policy) : NULL;
	copy->secret_source = spec->secret_source ? strdup(spec->secret_source) : NULL;
	copy->parent = spec->parent ? strdup(spec->parent) : NULL;
	for (int i = 0; i < QO_MAX; i++) {
		copy->qemu_opt[i] = spec->qemu_opt[i] ? strdup(spec->qemu_opt[i]) : NULL;
		if (spec->qemu_opt[i] && !copy->qemu_opt[i])
			goto fail;
	}

	/* from here on the copy owns nothing it shares with the original */
	copy->mounts = NULL;
	copy->ll = NULL;
	copy->fds = NULL;
	copy->layers = copy->argv = copy->env = NULL;
	copy->egress_deny = copy->egress_allow = copy->proxy_allow = copy->pubs = NULL;
	copy->routes = copy->route_hdrs = NULL;
	copy->snap_inc = NULL;
	copy->seccomp_nrs = copy->seccomp_nrs32 = NULL;
	copy->seccomp_nn = copy->seccomp_nn32 = 0;
	if ((spec->seccomp_nn && !(copy->seccomp_nrs = malloc(sizeof(long) * spec->seccomp_nn))) ||
	    (spec->seccomp_nn32 && !(copy->seccomp_nrs32 = malloc(sizeof(long) * spec->seccomp_nn32))))
		goto fail;
	if (spec->seccomp_nn)
		memcpy(copy->seccomp_nrs, spec->seccomp_nrs, sizeof(long) * spec->seccomp_nn);
	if (spec->seccomp_nn32)
		memcpy(copy->seccomp_nrs32, spec->seccomp_nrs32, sizeof(long) * spec->seccomp_nn32);
	copy->seccomp_path = spec->seccomp_path ? strdup(spec->seccomp_path) : NULL;
	if (spec->seccomp_path && !copy->seccomp_path)
		goto fail;
	copy->nfds = 0;
	copy->nmounts = copy->nll = 0;
	copy->stdio[0] = copy->stdio[1] = copy->stdio[2] = -1;

	if ((spec->root_path && !copy->root_path) || (spec->image && !copy->image) || (spec->cwd && !copy->cwd) ||
	    (spec->hostname && !copy->hostname) || (spec->apparmor && !copy->apparmor) ||
	    (spec->netname && !copy->netname) ||
	    (spec->preset_used && !copy->preset_used) || (spec->policy && !copy->policy) ||
	    (spec->secret_source && !copy->secret_source) || (spec->parent && !copy->parent) ||
	    (spec->seccomp_nn && !copy->seccomp_nrs) || (spec->seccomp_nn32 && !copy->seccomp_nrs32))
		goto fail;

#define COPY_LIST(field, count) \
	do { \
		if (spec->count && copy_strv(&copy->field, spec->field, spec->count)) \
			goto fail; \
	} while (0)
	COPY_LIST(layers, nlayers);
	COPY_LIST(env, nenv);
	COPY_LIST(egress_deny, n_deny);
	COPY_LIST(egress_allow, n_allow);
	COPY_LIST(proxy_allow, nproxy);
	COPY_LIST(routes, nroutes);
	COPY_LIST(route_hdrs, nrhdr);
	COPY_LIST(pubs, npubs);
	COPY_LIST(snap_inc, nsnap_inc);
#undef COPY_LIST

	if (spec->argv) {
		while (spec->argv[argc])
			argc++;
		if (copy_strv(&copy->argv, spec->argv, argc))
			goto fail;
	}
	if (dup_mounts(copy, spec) || dup_landlock(copy, spec))
		goto fail;
	return copy;

fail:
	juno_spec_free(copy);
	return NULL;
}

int juno_spec_set_compat32(juno_spec *spec, int allow)
{
#ifdef __x86_64__
	spec->compat32 = !!allow;
	return 0;
#else
	(void)spec;
	if (allow) {
		juno_seterr("compat32 is only available on x86_64");
		return -ENOTSUP;
	}
	return 0;
#endif
}

int juno_spec_set_tty(juno_spec *spec, int on)
{
	spec->tty = !!on;
	return 0;
}

void juno_spec_clear_keepcaps(juno_spec *spec)
{
	spec->keepcaps = 0;
}

int juno_spec_set_idmap_full(juno_spec *spec, int full)
{
	spec->idmap_full = !!full;
	return 0;
}

int juno_spec_set_user(juno_spec *spec, int uid, int gid)
{
	if (uid < 0 || uid > MAX_ID || gid > MAX_ID)
		return -EINVAL;
	spec->user_set = true;
	spec->uid = uid;
	spec->gid = gid < 0 ? uid : gid;
	return 0;
}

/* Take the id switch back out (the sh sugar adds it for ns; the qemu backend refuses a user). */
void juno_spec_clear_user(juno_spec *spec)
{
	spec->user_set = false;
	spec->uid = 0;
	spec->gid = 0;
}

/* a.b.c.d[/n] -> network order address and prefix length */
int juno_parse_cidr(const char *text, uint32_t *addr, int *plen)
{
	unsigned a, b, c, d, prefix = 32;
	char trailing;
	int matched = sscanf(text, "%u.%u.%u.%u/%u%c", &a, &b, &c, &d, &prefix, &trailing);

	if (matched != 5 && (matched = sscanf(text, "%u.%u.%u.%u%c", &a, &b, &c, &d, &trailing)) != 4)
		return -EINVAL;
	if (a > 255 || b > 255 || c > 255 || d > 255 || prefix > 32)
		return -EINVAL;
	*addr = htonl(a << 24 | b << 16 | c << 8 | d);
	*plen = prefix;
	return 0;
}

int juno_spec_add_egress(juno_spec *spec, int allow, const char *cidr)
{
	uint32_t addr;
	int plen;
	char *copy;

	if (!cidr || juno_parse_cidr(cidr, &addr, &plen))
		return -EINVAL;
	copy = strdup(cidr);
	if (!copy)
		return -ENOMEM;
	if (allow)
		return juno_append(&spec->egress_allow, &spec->n_allow, copy) ? -ENOMEM : 0;
	return juno_append(&spec->egress_deny, &spec->n_deny, copy) ? -ENOMEM : 0;
}

/* HOST:PORT, host case-insensitive, optional leading "*." */
int juno_spec_add_proxy_allow(juno_spec *spec, const char *host_port)
{
	const char *colon = host_port ? strrchr(host_port, ':') : NULL;
	char *end, *copy;
	long port;

	if (!colon || colon == host_port || strlen(host_port) > MAX_PROXY_ENTRY_LEN)
		return -EINVAL;
	port = strtol(colon + 1, &end, 10);
	if (*end || port < 1 || port > MAX_PORT)
		return -EINVAL;
	for (const char *p = host_port; p < colon; p++) {
		if ((unsigned char)*p <= ' ' || *p == '/')
			return -EINVAL;
	}

	copy = strdup(host_port);
	if (!copy)
		return -ENOMEM;
	for (char *p = copy; p < copy + (colon - host_port); p++) {
		if (*p >= 'A' && *p <= 'Z')
			*p += 'a' - 'A';
	}
	/* "example.com." is the same name: one trailing dot is dropped so it still matches */
	if (colon - host_port > 1 && copy[colon - host_port - 1] == '.')
		memmove(copy + (colon - host_port) - 1, copy + (colon - host_port),
			strlen(copy + (colon - host_port)) + 1);
	return juno_append(&spec->proxy_allow, &spec->nproxy, copy) ? -ENOMEM : 0;
}

static int token_ok(const char *s, size_t max, const char *extra)
{
	size_t n = strlen(s);

	if (!n || n >= max)
		return 0;
	for (; *s; s++) {
		if (!isalnum((unsigned char)*s) && !strchr(extra, *s))
			return 0;
	}
	return 1;
}

/* "NAME=https://host[:port][/base]" -> name, lowercase host, port (443), base without trailing slash */
int juno_route_split(const char *entry, struct juno_route *out)
{
	const char *eq = strchr(entry, '='), *p, *host_end, *slash;
	size_t n;
	char *end;

	if (!eq || eq == entry || (size_t)(eq - entry) >= ROUTE_NAME_MAX)
		return -EINVAL;
	memcpy(out->name, entry, eq - entry);
	out->name[eq - entry] = 0;
	if (!token_ok(out->name, ROUTE_NAME_MAX, "-_"))
		return -EINVAL;
	p = eq + 1;
	if (strncmp(p, "https://", 8))
		return -EINVAL;
	p += 8;
	slash = strchr(p, '/');
	host_end = slash ? slash : p + strlen(p);
	snprintf(out->base, sizeof out->base, "%s", slash ? slash : "");
	n = strlen(out->base);
	while (n && out->base[n - 1] == '/')
		out->base[--n] = 0;
	if (strlen(out->base) + 1 >= ROUTE_BASE_MAX || strstr(out->base, "..") || strpbrk(out->base, "?#\\ "))
		return -EINVAL;
	out->port = 443;
	{
		const char *colon = memchr(p, ':', host_end - p);
		long port;

		if (colon) {
			port = strtol(colon + 1, &end, 10);
			if (end != host_end || port < 1 || port > MAX_PORT)
				return -EINVAL;
			out->port = (int)port;
			host_end = colon;
		}
	}
	n = host_end - p;
	if (!n || n >= ROUTE_HOST_MAX)
		return -EINVAL;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = p[i];

		if (!isalnum(c) && c != '.' && c != '-')
			return -EINVAL;
		out->host[i] = tolower(c);
	}
	out->host[n] = 0;
	return 0;
}

int juno_route_header_split(const char *entry, char *route, char *hdr, char *secret)
{
	const char *colon = strchr(entry, ':'), *eq = colon ? strchr(colon, '=') : NULL;

	if (!colon || !eq || colon == entry || (size_t)(colon - entry) >= ROUTE_NAME_MAX ||
	    eq - colon <= 1 || (size_t)(eq - colon - 1) >= ROUTE_HDR_MAX || strncmp(eq + 1, "secret:", 7) ||
	    strlen(eq + 8) >= SECRET_NAME_MAX)
		return -EINVAL;
	memcpy(route, entry, colon - entry);
	route[colon - entry] = 0;
	memcpy(hdr, colon + 1, eq - colon - 1);
	hdr[eq - colon - 1] = 0;
	snprintf(secret, SECRET_NAME_MAX, "%s", eq + 8);
	if (!token_ok(route, ROUTE_NAME_MAX, "-_") || !token_ok(hdr, ROUTE_HDR_MAX, "-_") ||
	    !token_ok(secret, SECRET_NAME_MAX, "-_.") || secret[0] == '.')
		return -EINVAL;
	return 0;
}

int juno_spec_add_route(juno_spec *spec, const char *value)
{
	struct juno_route r;
	char *copy;
	char text[ROUTE_NAME_MAX + ROUTE_HOST_MAX + ROUTE_BASE_MAX + 32];

	if (!value || juno_route_split(value, &r))
		return -EINVAL;
	for (int i = 0; i < spec->nroutes; i++) {
		struct juno_route o;

		if (!juno_route_split(spec->routes[i], &o) && !strcmp(o.name, r.name))
			return -EEXIST;
	}
	snprintf(text, sizeof text, "%s=https://%s:%d%s", r.name, r.host, r.port, r.base);
	copy = strdup(text);
	if (!copy)
		return -ENOMEM;
	return juno_append(&spec->routes, &spec->nroutes, copy) ? -ENOMEM : 0;
}

int juno_spec_add_route_header(juno_spec *spec, const char *value)
{
	char route[ROUTE_NAME_MAX], hdr[ROUTE_HDR_MAX], secret[SECRET_NAME_MAX];
	char *copy;

	if (!value || juno_route_header_split(value, route, hdr, secret))
		return -EINVAL;
	copy = strdup(value);
	if (!copy)
		return -ENOMEM;
	return juno_append(&spec->route_hdrs, &spec->nrhdr, copy) ? -ENOMEM : 0;
}

int juno_spec_set_secret_source(juno_spec *spec, const char *value)
{
	char *copy;

	if (!value || !juno_secret_scheme_ok(value))
		return -EINVAL;
	copy = strdup(value);
	if (!copy)
		return -ENOMEM;
	free(spec->secret_source);
	spec->secret_source = copy;
	return 0;
}
