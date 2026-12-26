/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "internal.h"
#include "ns/ns.h"
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define MAX_LINE (8u << 20)
#define MAX_RESTARTS_LIMIT 1000000
#define MAX_TIMEOUT_SECONDS 3.0e8
#define MAX_SIZE_VALUE (1ull << 50)
#define NUM_CAPS 64

/* Splits a shell-like quoted word list: 'single', "double" with \\ escapes, \x outside. */
static int shell_split(const char *text, char ***out, int *count)
{
	char *word = malloc(strlen(text) + 1);

	if (!word)
		return -ENOMEM;
	*out = NULL;
	*count = 0;

	for (;;) {
		size_t len = 0;
		char *copy;

		while (isspace((unsigned char)*text))
			text++;
		if (!*text)
			break;

		while (*text && !isspace((unsigned char)*text)) {
			if (*text == '\'') {
				const char *close = strchr(text + 1, '\'');

				if (!close)
					goto bad;
				memcpy(word + len, text + 1, close - text - 1);
				len += close - text - 1;
				text = close + 1;
			} else if (*text == '"') {
				for (text++; *text != '"'; text++) {
					if (!*text)
						goto bad;
					if (*text == '\\' && text[1])
						text++;
					word[len++] = *text;
				}
				text++;
			} else {
				if (*text == '\\' && text[1])
					text++;
				word[len++] = *text++;
			}
		}
		word[len] = 0;

		copy = strdup(word);
		if (!copy || juno_append(out, count, copy))
			goto bad;
	}
	free(word);
	return *count ? 0 : -EINVAL;

bad:
	free(word);
	for (int i = 0; i < *count; i++)
		free((*out)[i]);
	free(*out);
	*out = NULL;
	*count = 0;
	return -EINVAL;
}

static void put_quoted(FILE *fp, const char *arg)
{
	if (*arg && !strpbrk(arg, " \t\n'\"\\#$&;|<>()*?[]{}~`!")) {
		fputs(arg, fp);
		return;
	}
	fputc('\'', fp);
	for (; *arg; arg++) {
		if (*arg == '\'')
			fputs("'\\''", fp);
		else
			fputc(*arg, fp);
	}
	fputc('\'', fp);
}

int juno_parse_number(const char *value, uint64_t *out)
{
	char *end;

	errno = 0;
	if (!*value || *value == '-')
		return -EINVAL;
	*out = strtoull(value, &end, 0);
	return (*end || errno) ? -EINVAL : 0;
}

/* bytes, with an optional K, M or G suffix */
int juno_parse_size(const char *value, uint64_t *out)
{
	unsigned long long number, multiplier = 1;
	char *end;

	errno = 0;
	if (!*value || *value == '-')
		return -EINVAL;
	number = strtoull(value, &end, 10);
	if (errno || end == value)
		return -EINVAL;

	if (*end == 'k' || *end == 'K') {
		multiplier = 1ull << 10;
		end++;
	} else if (*end == 'm' || *end == 'M') {
		multiplier = 1ull << 20;
		end++;
	} else if (*end == 'g' || *end == 'G') {
		multiplier = 1ull << 30;
		end++;
	}
	if (*end || number > MAX_SIZE_VALUE / multiplier)
		return -EINVAL;
	*out = number * multiplier;
	return 0;
}

static int split_bind(juno_spec *spec, const char *arg, unsigned flags)
{
	char *copy = strdup(arg);
	char *colon = copy ? strchr(copy, ':') : NULL;
	int rc = -EINVAL;

	if (colon) {
		*colon = 0;
		rc = juno_spec_add_mount(spec, JUNO_MOUNT_BIND, copy, colon + 1, flags);
	}
	free(copy);
	return rc;
}

/* overlay = DST:LOWER[:LOWER...], topmost lower first */
static int opt_overlay(juno_spec *spec, const char *value)
{
	const char *lowers = strchr(value, ':');
	char *dst;
	int rc;

	if (!lowers || lowers == value)
		return -EINVAL;
	dst = strndup(value, lowers - value);
	if (!dst)
		return -ENOMEM;
	rc = juno_spec_add_cow(spec, lowers + 1, dst, NULL);
	free(dst);
	return rc;
}

static int opt_bind_cow(juno_spec *spec, const char *value)
{
	char *copy = strdup(value), *dst, *upper;
	int rc = -EINVAL;

	if (!copy)
		return -ENOMEM;
	dst = strchr(copy, ':');
	if (dst) {
		*dst++ = 0;
		upper = strchr(dst, ':');
		if (upper)
			*upper++ = 0;
		rc = juno_spec_add_cow(spec, copy, dst, upper && *upper ? upper : NULL);
	}
	free(copy);
	return rc;
}

/* One handler per spec key; each returns 0 or -errno and the caller reports the bad value. */

static int opt_root(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "host-ro"))
		return juno_spec_set_root(spec, JUNO_ROOT_HOST_RO, NULL);
	if (!strncmp(value, "dir:", 4))
		return juno_spec_set_root(spec, JUNO_ROOT_DIR, value + 4);
	if (!strcmp(value, "overlay"))
		return juno_spec_set_root(spec, JUNO_ROOT_OVERLAY, NULL);
	if (!strncmp(value, "overlay:", 8))
		return juno_spec_set_root(spec, JUNO_ROOT_OVERLAY, value + 8);
	if (!strncmp(value, "image:", 6))
		return juno_spec_set_root(spec, JUNO_ROOT_IMAGE, value + 6);
	return -EINVAL;
}

static int opt_device(juno_spec *spec, const char *value) { return juno_spec_add_device(spec, value); }
static int opt_layer(juno_spec *spec, const char *value) { return juno_spec_add_layer(spec, value); }
static int opt_bind(juno_spec *spec, const char *value) { return split_bind(spec, value, 0); }
static int opt_bind_ro(juno_spec *spec, const char *value) { return split_bind(spec, value, JUNO_MNT_RO); }

static int opt_tmpfs(juno_spec *spec, const char *value)
{
	return juno_spec_add_mount(spec, JUNO_MOUNT_TMPFS, NULL, value, 0);
}

static int opt_mask(juno_spec *spec, const char *value) { return juno_spec_add_mask(spec, value, 0); }
static int opt_mask_opt(juno_spec *spec, const char *value) { return juno_spec_add_mask(spec, value, JUNO_MASK_OPTIONAL); }
static int opt_policy(juno_spec *spec, const char *value) { return juno_spec_set_policy(spec, value); }

/* what juno_spec_save writes: the policy itself, so it travels with the spec and cannot go stale */
static int opt_policy_data(juno_spec *spec, const char *value)
{
	struct juno_policy *p;
	int rc = juno_policy_parse_text(value, "policy", &p);

	if (rc)
		return rc;
	if (!spec->policy_root[0])
		juno_policy_root_id(p, spec->policy_root);
	rc = juno_policy_tighten(&spec->policy, p);
	juno_policy_free(p);
	return rc;
}

static int opt_policy_root(juno_spec *spec, const char *value)
{
	if (strlen(value) != JUNO_POLICY_ID_LEN - 1 || strspn(value, "0123456789abcdef") != strlen(value))
		return -EINVAL;
	memcpy(spec->policy_root, value, JUNO_POLICY_ID_LEN);
	return 0;
}

/* records which preset the option list came from; the preset itself is not applied again */
static int opt_preset_applied(juno_spec *spec, const char *value)
{
	char *copy = strdup(value);

	if (!copy)
		return -ENOMEM;
	free(spec->preset_used);
	spec->preset_used = copy;
	return 0;
}

/* sh --compat: share the host pid namespace; a dry run drops it (qemu: guest pids) */
static int opt_compat_pids(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "yes"))
		spec->compat_pids = true;
	else if (!strcmp(value, "no"))
		spec->compat_pids = false;
	else
		return -EINVAL;
	return 0;
}

static int yes_no(const char *value, const char *yes, const char *no, bool *out)
{
	if (!strcmp(value, yes))
		*out = true;
	else if (!strcmp(value, no))
		*out = false;
	else
		return -EINVAL;
	return 0;
}

static int opt_mount(juno_spec *spec, const char *value) { return yes_no(value, "allow", "deny", &spec->mount_ok); }
static int opt_ns(juno_spec *spec, const char *value) { return yes_no(value, "child", "none", &spec->ns_child); }

static int opt_ns_cap(juno_spec *spec, const char *value)
{
	char *end;
	long fd;

	if (strncmp(value, "fd:", 3) || !value[3])
		return -EINVAL;
	errno = 0;
	fd = strtol(value + 3, &end, 10);
	if (errno || *end || fd < 3 || fd > INT_MAX)
		return -EINVAL;
	return juno_spec_pass_fd(spec, (int)fd, (int)fd);
}

static int opt_pristine(juno_spec *spec, const char *value) { return yes_no(value, "yes", "no", &spec->pristine_root); }
static int opt_ctty(juno_spec *spec, const char *value) { return yes_no(value, "keep", "new", &spec->ctty_keep); }

static int fs_mode(const char *value, const char *fresh, int *out)
{
	if (fresh && !strcmp(value, fresh))
		*out = JUNO_FS_FRESH;
	else if (!strcmp(value, "host"))
		*out = JUNO_FS_HOST;
	else if (!strcmp(value, "none"))
		*out = JUNO_FS_NONE;
	else
		return -EINVAL;
	return 0;
}

static int opt_proc(juno_spec *spec, const char *value) { return fs_mode(value, "fresh", &spec->proc_mode); }
static int opt_sys(juno_spec *spec, const char *value) { return fs_mode(value, NULL, &spec->sys_mode); }
static int opt_dev(juno_spec *spec, const char *value) { return fs_mode(value, "cell", &spec->dev_mode); }

/* USER[:GROUP] or :GROUP; names are looked up at start, in the root */
static int opt_userspec(juno_spec *spec, const char *value)
{
	const char *colon = strchr(value, ':');

	if (!*value || (colon == value && !colon[1]) || (colon && strchr(colon + 1, ':')) ||
	    strlen(value) >= sizeof spec->userspec || strchr(value, '\n')) {
		juno_seterr("userspec: want USER[:GROUP] or :GROUP");
		return -EINVAL;
	}
	snprintf(spec->userspec, sizeof spec->userspec, "%s", value);
	return 0;
}

static int opt_groups(juno_spec *spec, const char *value)
{
	if (strspn(value, ",") == strlen(value) || strlen(value) >= sizeof spec->groups ||
	    strpbrk(value, ":\n")) {
		juno_seterr("groups: want G1,G2,...");
		return -EINVAL;
	}
	snprintf(spec->groups, sizeof spec->groups, "%s", value);
	return 0;
}

static int opt_host_ns(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "pid"))
		spec->compat_pids = true;
	else if (!strcmp(value, "net"))
		return juno_spec_set_net(spec, JUNO_NET_HOST, NULL);
	else if (!strcmp(value, "ipc"))
		spec->host_ipc = true;
	else if (!strcmp(value, "uts"))
		spec->host_uts = true;
	else
		return -EINVAL;
	return 0;
}

/* every namespace the cell's own again */
static int opt_isolate(juno_spec *spec, const char *value)
{
	if (strcmp(value, "yes"))
		return -EINVAL;
	spec->compat_pids = spec->host_ipc = spec->host_uts = false;
	if (spec->net == JUNO_NET_HOST)
		return juno_spec_set_net(spec, JUNO_NET_NONE, NULL);
	return 0;
}

static int opt_net(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "none"))
		return juno_spec_set_net(spec, JUNO_NET_NONE, NULL);
	if (!strcmp(value, "host"))
		return juno_spec_set_net(spec, JUNO_NET_HOST, NULL);
	if (!strncmp(value, "shared:", 7))
		return juno_spec_set_net(spec, JUNO_NET_SHARED, value + 7);
	if (!strcmp(value, "nat"))
		return juno_spec_set_net(spec, JUNO_NET_NAT, NULL);
	if (!strcmp(value, "nat:host"))
		return juno_spec_set_net(spec, JUNO_NET_NAT, "host");
	if (!strcmp(value, "nat:lan"))
		return juno_spec_set_net(spec, JUNO_NET_NAT, "lan");
	return -EINVAL;
}

static int opt_backend(juno_spec *spec, const char *value) { return juno_spec_set_backend(spec, value); }
#define QOPT(n, which) static int n(juno_spec *spec, const char *value) { return juno_qemu_set_opt(spec, which, value); }
QOPT(opt_q_arch, QO_ARCH) QOPT(opt_q_machine, QO_MACHINE) QOPT(opt_q_kernel, QO_KERNEL)
QOPT(opt_q_initrd, QO_INITRD) QOPT(opt_q_image, QO_IMAGE) QOPT(opt_q_share, QO_SHARE) QOPT(opt_q_cpus, QO_CPUS)
QOPT(opt_q_image_cache, QO_IMAGE_CACHE) QOPT(opt_q_host_cell, QO_HOST_CELL) QOPT(opt_q_inner, QO_INNER) QOPT(opt_docker_image, QO_DOCKER_IMAGE)

static int opt_hostname(juno_spec *spec, const char *value) { return juno_spec_set_hostname(spec, value); }

static int opt_apparmor(juno_spec *spec, const char *value) { return juno_spec_set_apparmor(spec, value, 0); }
static int opt_apparmor_opt(juno_spec *spec, const char *value)
{
	return juno_spec_set_apparmor(spec, value, JUNO_APPARMOR_OPTIONAL);
}

static int opt_env(juno_spec *spec, const char *value)
{
	char *copy = strdup(value);
	char *equals = copy ? strchr(copy, '=') : NULL;
	int rc = -EINVAL;

	if (equals) {
		*equals = 0;
		rc = juno_spec_set_env(spec, copy, equals + 1);
	}
	free(copy);
	return rc;
}

static int opt_cwd(juno_spec *spec, const char *value) { return juno_spec_set_cwd(spec, value); }

static int set_numeric_limit(juno_spec *spec, int which, const char *value)
{
	uint64_t number;
	int rc = juno_parse_number(value, &number);

	return rc ?: juno_spec_set_limit(spec, which, number);
}

static int opt_mem(juno_spec *spec, const char *value) { return set_numeric_limit(spec, JUNO_LIMIT_MEMORY, value); }
static int opt_pids(juno_spec *spec, const char *value) { return set_numeric_limit(spec, JUNO_LIMIT_PIDS, value); }
static int opt_nofile(juno_spec *spec, const char *value) { return set_numeric_limit(spec, JUNO_LIMIT_NOFILE, value); }
static int opt_disk_max(juno_spec *spec, const char *value)
{
	uint64_t bytes;
	int rc = juno_parse_size(value, &bytes);

	return rc || !bytes ? -EINVAL : juno_spec_set_limit(spec, JUNO_LIMIT_DISK, bytes);
}

static int opt_cpu_weight(juno_spec *spec, const char *value)
{
	return set_numeric_limit(spec, JUNO_LIMIT_CPU_WEIGHT, value);
}

static int opt_timeout(juno_spec *spec, const char *value)
{
	char *end;
	double seconds = strtod(value, &end);

	/* finite and bounded: no nan, no inf, no value that overflows the millisecond counter */
	if (*end || !*value || !(seconds >= 0) || seconds > MAX_TIMEOUT_SECONDS)
		return -EINVAL;
	return juno_spec_set_limit(spec, JUNO_LIMIT_TIMEOUT_MS, (uint64_t)(seconds * 1000 + 0.5));
}

static int opt_seccomp(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "default"))
		return juno_spec_set_seccomp(spec, JUNO_SECCOMP_DEFAULT);
	if (!strcmp(value, "strict"))
		return juno_spec_set_seccomp(spec, JUNO_SECCOMP_STRICT);
	if (!strcmp(value, "off"))
		return juno_spec_set_seccomp(spec, JUNO_SECCOMP_OFF);
	if (!strcmp(value, "allowlist"))
		return juno_spec_set_seccomp(spec, JUNO_SECCOMP_ALLOWLIST);
	if (!strcmp(value, "learn"))
		return juno_spec_set_seccomp(spec, JUNO_SECCOMP_LEARN);
	if (!strcmp(value, "denylist"))
		return juno_spec_set_seccomp(spec, JUNO_SECCOMP_DENYLIST);
	if (!strcmp(value, "abi"))
		return juno_spec_set_seccomp(spec, JUNO_SECCOMP_ABI);
	if (!strncmp(value, "file:", 5)) {
		char why[300] = "";
		long *nrs = NULL, *nrs32 = NULL;
		int nn = 0, nn32 = 0;
		int rc = ns_seccomp_parse(value + 5, &nrs, &nn, &nrs32, &nn32, why, sizeof why);

		if (rc) {
			juno_seterr("%s", why[0] ? why : "bad seccomp file");
			return rc;
		}
		free(spec->seccomp_nrs);
		free(spec->seccomp_nrs32);
		free(spec->seccomp_path);
		spec->seccomp_nrs = nrs;
		spec->seccomp_nn = nn;
		spec->seccomp_nrs32 = nrs32;
		spec->seccomp_nn32 = nn32;
		spec->seccomp_path = strdup(value + 5);
		if (!spec->seccomp_path)
			return -ENOMEM;
		return juno_spec_set_seccomp(spec, JUNO_SECCOMP_FILE);
	}
	return -EINVAL;
}

static int opt_keep_cap(juno_spec *spec, const char *value)
{
	int cap = juno_cap_from_name(value);

	return cap < 0 ? cap : juno_spec_keep_cap(spec, cap);
}

static int opt_landlock_ro(juno_spec *spec, const char *value)
{
	return juno_spec_add_landlock(spec, value, JUNO_LL_READ);
}

static int opt_landlock_rw(juno_spec *spec, const char *value)
{
	return juno_spec_add_landlock(spec, value, JUNO_LL_READ | JUNO_LL_WRITE);
}

static int opt_landlock_ro_opt(juno_spec *spec, const char *value)
{
	return juno_spec_add_landlock(spec, value, JUNO_LL_READ | JUNO_LL_OPTIONAL);
}

static int opt_landlock_rw_opt(juno_spec *spec, const char *value)
{
	return juno_spec_add_landlock(spec, value, JUNO_LL_READ | JUNO_LL_WRITE | JUNO_LL_OPTIONAL);
}

static int opt_mem_fallback(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "rlimit"))
		spec->mem_fallback = true;
	else if (!strcmp(value, "none"))
		spec->mem_fallback = false;
	else
		return -EINVAL;
	return 0;
}

static int opt_tmp_size(juno_spec *spec, const char *value) { return juno_parse_size(value, &spec->tmp_size); }
static int opt_run_size(juno_spec *spec, const char *value) { return juno_parse_size(value, &spec->run_size); }
static int opt_shm_size(juno_spec *spec, const char *value) { return juno_parse_size(value, &spec->shm_size); }
static int opt_tmpfs_size(juno_spec *spec, const char *value) { return juno_parse_size(value, &spec->tmpfs_size); }
static int opt_log_max(juno_spec *spec, const char *value) { return juno_parse_size(value, &spec->log_max); }

static int opt_egress_deny(juno_spec *spec, const char *value) { return juno_spec_add_egress(spec, 0, value); }
static int opt_egress_allow(juno_spec *spec, const char *value) { return juno_spec_add_egress(spec, 1, value); }
static int opt_proxy_allow(juno_spec *spec, const char *value) { return juno_spec_add_proxy_allow(spec, value); }

static int opt_route(juno_spec *spec, const char *value) { return juno_spec_add_route(spec, value); }
static int opt_route_header(juno_spec *spec, const char *value) { return juno_spec_add_route_header(spec, value); }
static int opt_secret_source(juno_spec *spec, const char *value) { return juno_spec_set_secret_source(spec, value); }

static int opt_idmap(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "full"))
		return juno_spec_set_idmap_full(spec, 1);
	if (!strcmp(value, "single"))
		return juno_spec_set_idmap_full(spec, 0);
	return -EINVAL;
}

/* UID or UID:GID */
static int opt_user(juno_spec *spec, const char *value)
{
	char *end;
	long uid = strtol(value, &end, 10);
	long gid = -1;

	if (end == value || uid < 0)
		return -EINVAL;
	if (*end == ':') {
		char *gid_end;

		gid = strtol(end + 1, &gid_end, 10);
		if (gid_end == end + 1 || *gid_end)
			return -EINVAL;
	} else if (*end) {
		return -EINVAL;
	}
	return juno_spec_set_user(spec, (int)uid, (int)gid);
}

static int opt_preset(juno_spec *spec, const char *value) { return juno_spec_apply_preset(spec, value); }

static int opt_init(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "tiny"))
		return juno_spec_set_init(spec, JUNO_INIT_TINY);
	if (!strcmp(value, "none"))
		return juno_spec_set_init(spec, JUNO_INIT_NONE);
	return -EINVAL;
}

static int opt_init_dumpable(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "yes"))
		return juno_spec_set_init_dumpable(spec, 1);
	if (!strcmp(value, "no"))
		return juno_spec_set_init_dumpable(spec, 0);
	return -EINVAL;
}

static int opt_nesting(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "allow"))
		return juno_spec_set_nesting(spec, 1);
	if (!strcmp(value, "deny"))
		return juno_spec_set_nesting(spec, 0);
	return -EINVAL;
}

static int opt_compat32(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "yes"))
		return juno_spec_set_compat32(spec, 1);
	if (!strcmp(value, "no"))
		return juno_spec_set_compat32(spec, 0);
	return -EINVAL;
}

static int opt_publish(juno_spec *spec, const char *value) { return juno_spec_add_publish(spec, value); }

static int opt_restart(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "no"))
		return juno_spec_set_restart(spec, JUNO_RESTART_NO, spec->max_restarts);
	if (!strcmp(value, "on-failure"))
		return juno_spec_set_restart(spec, JUNO_RESTART_ON_FAILURE, spec->max_restarts);
	if (!strcmp(value, "always"))
		return juno_spec_set_restart(spec, JUNO_RESTART_ALWAYS, spec->max_restarts);
	return -EINVAL;
}

static int opt_max_restarts(juno_spec *spec, const char *value)
{
	uint64_t number;

	if (juno_parse_number(value, &number) || number > MAX_RESTARTS_LIMIT)
		return -EINVAL;
	return juno_spec_set_restart(spec, spec->restart, (int)number);
}

/* snapshot-include = /cell/path: must name an rw bind destination when a snapshot is taken */
static int opt_snapshot_include(juno_spec *spec, const char *value)
{
	size_t len = strlen(value);
	char *copy;

	if (value[0] != '/' || len < 2 || len > 4096 || strstr(value, "/../") || strstr(value, "/./") ||
	    (len >= 3 && !strcmp(value + len - 3, "/..")) || (len >= 2 && !strcmp(value + len - 2, "/.")))
		return -EINVAL;
	for (int i = 0; i < spec->nsnap_inc; i++) {
		if (!strcmp(spec->snap_inc[i], value))
			return 0;
	}
	copy = strdup(value);
	if (!copy)
		return -ENOMEM;
	return juno_append(&spec->snap_inc, &spec->nsnap_inc, copy) ? -ENOMEM : 0;
}

static int opt_delegate(juno_spec *spec, const char *value)
{
	if (!strcmp(value, "yes"))
		spec->delegate = true;
	else if (!strcmp(value, "no"))
		spec->delegate = false;
	else
		return -EINVAL;
	return 0;
}

static int opt_deleg_cells(juno_spec *spec, const char *value)
{
	return juno_parse_number(value, &spec->deleg_cells) || !spec->deleg_cells ? -EINVAL : 0;
}

static int opt_deleg_mem(juno_spec *spec, const char *value)
{
	return juno_parse_size(value, &spec->deleg_mem) || !spec->deleg_mem ? -EINVAL : 0;
}

static int opt_deleg_disk(juno_spec *spec, const char *value)
{
	return juno_parse_size(value, &spec->deleg_disk) || !spec->deleg_disk ? -EINVAL : 0;
}

static int opt_deleg_pids(juno_spec *spec, const char *value)
{
	return juno_parse_number(value, &spec->deleg_pids) || !spec->deleg_pids ? -EINVAL : 0;
}

/* set by the host when a cell starts a child through its sub-broker; the broker refuses it from a cell */
static int opt_parent(juno_spec *spec, const char *value)
{
	char *copy;

	if (!juno_valid_name(value))
		return -EINVAL;
	copy = strdup(value);
	if (!copy)
		return -ENOMEM;
	free(spec->parent);
	spec->parent = copy;
	return 0;
}

static int opt_argv(juno_spec *spec, const char *value)
{
	char **words;
	int count;
	int rc = shell_split(value, &words, &count);

	if (rc)
		return rc;
	rc = juno_spec_set_argv(spec, words);
	for (int i = 0; i < count; i++)
		free(words[i]);
	free(words);
	return rc;
}

static const struct spec_option {
	const char *key;
	int (*handler)(juno_spec *spec, const char *value);
} spec_options[] = {
	{ "backend", opt_backend }, { "qemu.arch", opt_q_arch }, { "qemu.machine", opt_q_machine },
	{ "qemu.kernel", opt_q_kernel }, { "qemu.initrd", opt_q_initrd }, { "qemu.image", opt_q_image },
	{ "qemu.share", opt_q_share }, { "qemu.cpus", opt_q_cpus },
	{ "qemu.image-cache", opt_q_image_cache }, { "qemu.host-cell", opt_q_host_cell }, { "qemu.inner", opt_q_inner }, { "docker.image", opt_docker_image },
	{ "root", opt_root }, { "layer", opt_layer }, { "bind", opt_bind }, { "bind-ro", opt_bind_ro },
	{ "bind-cow", opt_bind_cow }, { "overlay", opt_overlay },
	{ "tmpfs", opt_tmpfs }, { "net", opt_net }, { "hostname", opt_hostname }, { "env", opt_env },
	{ "apparmor", opt_apparmor }, { "apparmor-opt", opt_apparmor_opt },
	{ "disk-max", opt_disk_max }, { "cwd", opt_cwd }, { "mem", opt_mem }, { "pids", opt_pids }, { "nofile", opt_nofile },
	{ "cpu-weight", opt_cpu_weight }, { "timeout", opt_timeout }, { "seccomp", opt_seccomp },
	{ "keep-cap", opt_keep_cap }, { "landlock-ro", opt_landlock_ro }, { "landlock-rw", opt_landlock_rw },
	{ "landlock-ro-opt", opt_landlock_ro_opt }, { "landlock-rw-opt", opt_landlock_rw_opt },
	{ "mem-fallback", opt_mem_fallback }, { "tmp-size", opt_tmp_size }, { "run-size", opt_run_size },
	{ "shm-size", opt_shm_size }, { "tmpfs-size", opt_tmpfs_size }, { "log-max", opt_log_max },
	{ "egress-deny", opt_egress_deny }, { "egress-allow", opt_egress_allow },
	{ "egress-proxy-allow", opt_proxy_allow },
	{ "egress-route", opt_route }, { "egress-route-header", opt_route_header },
	{ "secret-source", opt_secret_source }, { "idmap", opt_idmap }, { "user", opt_user },
	{ "preset", opt_preset }, { "init", opt_init }, { "nesting", opt_nesting }, { "init-dumpable", opt_init_dumpable },
	{ "compat32", opt_compat32 }, { "publish", opt_publish }, { "restart", opt_restart },
	{ "max-restarts", opt_max_restarts }, { "argv", opt_argv }, { "mask", opt_mask },
	{ "mask-opt", opt_mask_opt }, { "policy", opt_policy }, { "policy-data", opt_policy_data },
	{ "policy-root", opt_policy_root },
	{ "preset-applied", opt_preset_applied }, { "compat-pids", opt_compat_pids },
	{ "mount", opt_mount }, { "userspec", opt_userspec }, { "groups", opt_groups },
	{ "host-ns", opt_host_ns }, { "isolate", opt_isolate }, { "proc", opt_proc }, { "sys", opt_sys },
	{ "dev", opt_dev }, { "device", opt_device }, { "pristine-root", opt_pristine }, { "ctty", opt_ctty }, { "ns", opt_ns }, { "ns-cap", opt_ns_cap },
	{ "snapshot-include", opt_snapshot_include },
	{ "delegate", opt_delegate }, { "delegate-max-cells", opt_deleg_cells },
	{ "delegate-max-mem", opt_deleg_mem }, { "delegate-max-pids", opt_deleg_pids }, { "delegate-max-disk", opt_deleg_disk }, { "parent", opt_parent },
};

const char *juno_spec_option_key(size_t i)
{
	return i < sizeof spec_options / sizeof *spec_options ? spec_options[i].key : NULL;
}

int juno_spec_set_option(juno_spec *spec, const char *key, const char *value)
{
	int (*handler)(juno_spec *, const char *) = NULL;
	int rc;

	if (strlen(value) > JUNO_MAX_VALUE) {
		juno_seterr("value of '%s' is longer than %u bytes", key, (unsigned)JUNO_MAX_VALUE);
		return -E2BIG;
	}

	for (size_t i = 0; i < sizeof spec_options / sizeof *spec_options; i++) {
		if (!strcmp(key, spec_options[i].key)) {
			handler = spec_options[i].handler;
			break;
		}
	}
	/* a handler that reported a specific error (a file: line) keeps it */
	juno_seterr("%s", "");
	/* workspace = DIR and broker = SOCKET belong to the agent preset */
	if (!handler && (!strcmp(key, "workspace") || !strcmp(key, "broker"))) {
		rc = juno_preset_param(spec, key, value);
	} else if (!handler) {
		juno_seterr("unknown key '%s'", key);
		return -EINVAL;
	} else {
		rc = handler(spec, value);
	}

	if (rc && !juno_error()[0])
		juno_seterr("bad value for '%s': '%s'", key, value);
	return rc;
}

/* \\ \n \r \xHH; anything else keeps its backslash */
static void unescape(char *value)
{
	char *out = value;

	for (char *p = value; *p; p++) {
		if (*p != '\\' || !p[1]) {
			*out++ = *p;
			continue;
		}
		p++;
		if (*p == '\\') {
			*out++ = '\\';
		} else if (*p == 'n') {
			*out++ = '\n';
		} else if (*p == 'r') {
			*out++ = '\r';
		} else if (*p == 'x' && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])) {
			char hex[3] = { p[1], p[2], 0 };
			char ch = (char)strtol(hex, NULL, 16);

			if (ch)
				*out++ = ch;
			p += 2;
		} else {
			*out++ = '\\';
			*out++ = *p;
		}
	}
	*out = 0;
}

/* One line, capped at max bytes: unlike getline, an endless source (/dev/zero) cannot grow the
 * buffer forever. Length with its newline, -1 at EOF, -E2BIG or -ENOMEM when it cannot be kept. */
static ssize_t kv_line(char **line, size_t *cap, FILE *fp, size_t max)
{
	size_t len = 0;

	for (;;) {
		int c = fgetc(fp);

		if (c == EOF) {
			if (len)
				break;
			return -1;
		}
		if (len + 1 >= *cap) {
			size_t grown = *cap ? *cap * 2 : 256;
			void *p;

			if (grown > max + 2)
				grown = max + 2;
			if (grown <= *cap)
				return -E2BIG;
			p = realloc(*line, grown);
			if (!p)
				return -ENOMEM;
			*line = p;
			*cap = grown;
		}
		(*line)[len++] = c;
		if (len > max)
			return -E2BIG;
		if (c == '\n')
			break;
	}
	(*line)[len] = 0;
	return (ssize_t)len;
}

/* Reads "key = value" lines; each pair goes to fn, a nonzero return stops with FILE:LINE: message. */
int juno_kv_read(FILE *fp, const char *label, int (*fn)(void *ud, const char *key, const char *value), void *ud)
{
	char *line = NULL;
	size_t cap = 0;
	ssize_t got;
	int line_no = 0, rc = 0;

	while ((got = kv_line(&line, &cap, fp, MAX_LINE)) != -1) {
		char *key, *equals, *key_end, *value, *end;
		char option_error[480];

		line_no++;
		if (got < 0) {	/* the line was too long to keep or to allocate */
			if (got == -E2BIG)
				juno_seterr("%s:%d: line longer than %u bytes", label, line_no, MAX_LINE);
			rc = got;
			break;
		}

		key = line;
		while (isspace((unsigned char)*key))
			key++;
		if (!*key || *key == '#')
			continue;
		key[strcspn(key, "\n")] = 0;
		end = key + strlen(key);
		while (end > key && isspace((unsigned char)end[-1]))
			*--end = 0;

		equals = strchr(key, '=');
		if (!equals) {
			juno_seterr("%s:%d: expected 'key = value'", label, line_no);
			rc = -EINVAL;
			break;
		}
		key_end = equals;
		while (key_end > key && isspace((unsigned char)key_end[-1]))
			key_end--;
		*key_end = 0;
		value = equals + 1;
		while (isspace((unsigned char)*value))
			value++;
		if (!*key) {
			juno_seterr("%s:%d: empty key", label, line_no);
			rc = -EINVAL;
			break;
		}

		unescape(value);
		if (fn(ud, key, value)) {
			snprintf(option_error, sizeof option_error, "%s", juno_error());
			juno_seterr("%s:%d: %s", label, line_no, option_error);
			rc = -EINVAL;
			break;
		}
	}
	/* a failed read is not an empty file: a directory or an I/O error must not pass as no keys */
	if (!rc && ferror(fp)) {
		juno_seterr("%s: read error", label);
		rc = -EIO;
	}
	free(line);
	return rc;
}

static int spec_kv(void *ud, const char *key, const char *value)
{
	return juno_spec_set_option(ud, key, value);
}

int juno_spec_read(FILE *fp, const char *label, juno_spec **out)
{
	juno_spec *spec = juno_spec_new();
	int rc;

	if (!spec)
		return -ENOMEM;
	rc = juno_kv_read(fp, label, spec_kv, spec);
	if (rc) {
		juno_spec_free(spec);
		return rc;
	}
	*out = spec;
	return 0;
}

int juno_spec_load(const char *path, juno_spec **out)
{
	FILE *fp = fopen(path, "re");
	int rc;

	if (!fp) {
		juno_seterr("%s: %s", path, strerror(errno));
		return -errno;
	}
	rc = juno_spec_read(fp, path, out);
	fclose(fp);
	return rc;
}

/* A spec image from memory: the same reader as juno_spec_load, without the file. */
int juno_spec_parse_text(const char *text, size_t len, const char *label, juno_spec **out)
{
	FILE *fp = fmemopen((void *)text, len, "r");
	int rc;

	if (!fp)
		return len ? -ENOMEM : -EINVAL;
	rc = juno_spec_read(fp, label, out);
	fclose(fp);
	return rc;
}

/* values are escaped so that no value can change the meaning of another line */
static void put_escaped(FILE *fp, const char *value)
{
	size_t len = strlen(value);

	for (size_t i = 0; i < len; i++) {
		unsigned char ch = value[i];

		if (ch == '\\')
			fputs("\\\\", fp);
		else if (ch == '\n')
			fputs("\\n", fp);
		else if (ch == '\r')
			fputs("\\r", fp);
		else if (ch < 0x20 || ch == 0x7f || (ch == ' ' && (i == 0 || i + 1 == len)))
			fprintf(fp, "\\x%02x", ch);
		else
			fputc(ch, fp);
	}
}

void juno_put_key_value(FILE *fp, const char *key, const char *value)
{
	fprintf(fp, "%s = ", key);
	put_escaped(fp, value);
	fputc('\n', fp);
}

static void write_root(const juno_spec *spec, FILE *fp)
{
	if (spec->root_kind == JUNO_ROOT_HOST_RO) {
		fputs("root = host-ro\n", fp);
	} else if (spec->root_kind == JUNO_ROOT_DIR) {
		fputs("root = dir:", fp);
		put_escaped(fp, spec->root_path);
		fputc('\n', fp);
	} else if (spec->root_kind == JUNO_ROOT_IMAGE) {
		fputs("root = image:", fp);
		put_escaped(fp, spec->image);
		fputc('\n', fp);
	} else if (spec->root_path) {
		fputs("root = overlay:", fp);
		put_escaped(fp, spec->root_path);
		fputc('\n', fp);
	} else {
		fputs("root = overlay\n", fp);
	}
}

static void write_mounts(const juno_spec *spec, FILE *fp)
{
	for (int i = 0; i < spec->nlayers; i++)
		juno_put_key_value(fp, "layer", spec->layers[i]);

	for (int i = 0; i < spec->nmounts; i++) {
		const struct juno_mount *mount = &spec->mounts[i];

		if (mount->flags & JUNO_MNT_INTERNAL)
			continue;
		if (mount->kind == JUNO_MOUNT_TMPFS) {
			juno_put_key_value(fp, "tmpfs", mount->dst);
			continue;
		}
		if (mount->kind == JUNO_MOUNT_MASK) {
			juno_put_key_value(fp, mount->flags & JUNO_MNT_OPT ? "mask-opt" : "mask", mount->dst);
			continue;
		}
		if (mount->kind == JUNO_MOUNT_COW && strchr(mount->lower, ':')) {
			fputs("overlay = ", fp);
			put_escaped(fp, mount->dst);
			fputc(':', fp);
			put_escaped(fp, mount->lower);
			fputc('\n', fp);
			continue;
		}
		if (mount->kind == JUNO_MOUNT_COW) {
			fputs("bind-cow = ", fp);
			put_escaped(fp, mount->lower);
			fputc(':', fp);
			put_escaped(fp, mount->dst);
			if (mount->src) {
				fputc(':', fp);
				put_escaped(fp, mount->src);
			}
			fputc('\n', fp);
			continue;
		}
		if (mount->flags & JUNO_MNT_DEVICE) {
			fputs("device = ", fp);
			put_escaped(fp, mount->src);
			fputc('\n', fp);
			continue;
		}
		fprintf(fp, "%s = ", mount->flags & JUNO_MNT_RO ? "bind-ro" : "bind");
		put_escaped(fp, mount->src);
		fputc(':', fp);
		put_escaped(fp, mount->dst);
		fputc('\n', fp);
	}
}

static void write_net(const juno_spec *spec, FILE *fp)
{
	if (spec->net == JUNO_NET_SHARED) {
		fputs("net = shared:", fp);
		put_escaped(fp, spec->netname);
		fputc('\n', fp);
	} else if (spec->net == JUNO_NET_NAT) {
		fprintf(fp, "net = %s\n", spec->nat_host ? "nat:host" : spec->nat_lan ? "nat:lan" : "nat");
	} else {
		fprintf(fp, "net = %s\n", spec->net == JUNO_NET_HOST ? "host" : "none");
	}
}

static void write_limits(const juno_spec *spec, FILE *fp)
{
	static const struct { int id; const char *key; } limits[] = {
		{ JUNO_LIMIT_MEMORY, "mem" }, { JUNO_LIMIT_PIDS, "pids" }, { JUNO_LIMIT_NOFILE, "nofile" },
		{ JUNO_LIMIT_CPU_WEIGHT, "cpu-weight" }, { JUNO_LIMIT_DISK, "disk-max" },
	};

	for (size_t i = 0; i < sizeof limits / sizeof *limits; i++) {
		if (spec->limit_set[limits[i].id])
			fprintf(fp, "%s = %llu\n", limits[i].key, (unsigned long long)spec->limit[limits[i].id]);
	}
	if (spec->limit_set[JUNO_LIMIT_TIMEOUT_MS])
		fprintf(fp, "timeout = %.3f\n", spec->limit[JUNO_LIMIT_TIMEOUT_MS] / 1000.0);
	if (spec->mem_fallback)
		fputs("mem-fallback = rlimit\n", fp);
	if (spec->tmp_size)
		fprintf(fp, "tmp-size = %llu\n", (unsigned long long)spec->tmp_size);
	if (spec->run_size)
		fprintf(fp, "run-size = %llu\n", (unsigned long long)spec->run_size);
	if (spec->shm_size)
		fprintf(fp, "shm-size = %llu\n", (unsigned long long)spec->shm_size);
	if (spec->tmpfs_size)
		fprintf(fp, "tmpfs-size = %llu\n", (unsigned long long)spec->tmpfs_size);
	if (spec->log_max)
		fprintf(fp, "log-max = %llu\n", (unsigned long long)spec->log_max);
}

static void write_argv(const juno_spec *spec, FILE *fp)
{
	char *text = NULL;
	size_t text_len = 0;
	FILE *mem;

	if (!spec->argv)
		return;
	/* the quoted word list is escaped like any other value */
	mem = open_memstream(&text, &text_len);
	if (!mem)
		return;
	for (char **arg = spec->argv; *arg; arg++) {
		if (arg != spec->argv)
			fputc(' ', mem);
		put_quoted(mem, *arg);
	}
	fclose(mem);
	juno_put_key_value(fp, "argv", text);
	free(text);
}

int juno_spec_write(const juno_spec *spec, FILE *fp)
{
static const char *const seccomp_names[] = { "default", "strict", "off", "allowlist", "learn", "file",
	"denylist", "abi" };
static const char *const fs_names[] = { "", "fresh", "host", "none" };
	char key[64];

	if (strcmp(spec->backend, "ns"))
		juno_put_key_value(fp, "backend", spec->backend);
	for (int i = 0; i < QO_MAX; i++) {
		if (spec->qemu_opt[i])
			juno_put_key_value(fp, juno_qemu_keys[i], spec->qemu_opt[i]);
	}
	if (spec->preset_used)
		juno_put_key_value(fp, "preset-applied", spec->preset_used);
	write_root(spec, fp);
	write_mounts(spec, fp);
	write_net(spec, fp);
	if (spec->hostname)
		juno_put_key_value(fp, "hostname", spec->hostname);
	if (spec->apparmor)
		juno_put_key_value(fp, spec->apparmor_opt ? "apparmor-opt" : "apparmor", spec->apparmor);
	for (int i = 0; i < spec->nenv; i++)
		juno_put_key_value(fp, "env", spec->env[i]);
	if (spec->cwd)
		juno_put_key_value(fp, "cwd", spec->cwd);
	write_limits(spec, fp);

	if (spec->seccomp == JUNO_SECCOMP_FILE && spec->seccomp_path)
		fprintf(fp, "seccomp = file:%s\n", spec->seccomp_path);
	else
		fprintf(fp, "seccomp = %s\n", seccomp_names[spec->seccomp]);
	for (int cap = 0; cap < NUM_CAPS; cap++) {
		if (spec->keepcaps >> cap & 1)
			fprintf(fp, "keep-cap = %d\n", cap);
	}
	for (int i = 0; i < spec->nll; i++) {
		snprintf(key, sizeof key, "landlock-%s%s", spec->ll[i].access & JUNO_LL_WRITE ? "rw" : "ro",
			 spec->ll[i].access & JUNO_LL_OPTIONAL ? "-opt" : "");
		juno_put_key_value(fp, key, spec->ll[i].path);
	}

	fprintf(fp, "init = %s\n", spec->init == JUNO_INIT_NONE ? "none" : "tiny");
	if (spec->init_nodump)
		fprintf(fp, "init-dumpable = no\n");
	else if (spec->init_dump_set)
		fprintf(fp, "init-dumpable = yes\n");
	fprintf(fp, "nesting = %s\n", spec->nesting ? "allow" : "deny");
	fprintf(fp, "compat32 = %s\n", spec->compat32 ? "yes" : "no");
	if (spec->compat_pids)
		fputs("compat-pids = yes\n", fp);
	if (spec->mount_ok)
		fputs("mount = allow\n", fp);
	if (spec->host_ipc)
		fputs("host-ns = ipc\n", fp);
	if (spec->host_uts)
		fputs("host-ns = uts\n", fp);
	if (spec->proc_mode)
		fprintf(fp, "proc = %s\n", fs_names[spec->proc_mode]);
	if (spec->sys_mode)
		fprintf(fp, "sys = %s\n", fs_names[spec->sys_mode]);
	if (spec->dev_mode)
		fprintf(fp, "dev = %s\n", spec->dev_mode == JUNO_FS_FRESH ? "cell" : fs_names[spec->dev_mode]);
	if (spec->pristine_root)
		fputs("pristine-root = yes\n", fp);
	if (spec->ctty_keep)
		fputs("ctty = keep\n", fp);
	if (spec->ns_child)
		fputs("ns = child\n", fp);
	if (spec->userspec[0])
		juno_put_key_value(fp, "userspec", spec->userspec);
	if (spec->groups[0])
		juno_put_key_value(fp, "groups", spec->groups);
	for (int i = 0; i < spec->n_deny; i++)
		juno_put_key_value(fp, "egress-deny", spec->egress_deny[i]);
	for (int i = 0; i < spec->n_allow; i++)
		juno_put_key_value(fp, "egress-allow", spec->egress_allow[i]);
	for (int i = 0; i < spec->nproxy; i++)
		juno_put_key_value(fp, "egress-proxy-allow", spec->proxy_allow[i]);
	for (int i = 0; i < spec->nroutes; i++)
		juno_put_key_value(fp, "egress-route", spec->routes[i]);
	for (int i = 0; i < spec->nrhdr; i++)
		juno_put_key_value(fp, "egress-route-header", spec->route_hdrs[i]);
	if (spec->secret_source)
		juno_put_key_value(fp, "secret-source", spec->secret_source);
	fprintf(fp, "idmap = %s\n", spec->idmap_full ? "full" : "single");
	if (spec->user_set)
		fprintf(fp, "user = %d:%d\n", spec->uid, spec->gid);
	for (int i = 0; i < spec->npubs; i++)
		juno_put_key_value(fp, "publish", spec->pubs[i]);

	for (int i = 0; i < spec->nsnap_inc; i++)
		juno_put_key_value(fp, "snapshot-include", spec->snap_inc[i]);
	if (spec->delegate)
		fputs("delegate = yes\n", fp);
	if (spec->deleg_cells)
		fprintf(fp, "delegate-max-cells = %llu\n", (unsigned long long)spec->deleg_cells);
	if (spec->deleg_mem)
		fprintf(fp, "delegate-max-mem = %llu\n", (unsigned long long)spec->deleg_mem);
	if (spec->deleg_disk)
		fprintf(fp, "delegate-max-disk = %llu\n", (unsigned long long)spec->deleg_disk);
	if (spec->deleg_pids)
		fprintf(fp, "delegate-max-pids = %llu\n", (unsigned long long)spec->deleg_pids);
	if (spec->parent)
		juno_put_key_value(fp, "parent", spec->parent);

	fprintf(fp, "restart = %s\n", spec->restart == JUNO_RESTART_ALWAYS ? "always" :
		spec->restart == JUNO_RESTART_ON_FAILURE ? "on-failure" : "no");
	fprintf(fp, "max-restarts = %d\n", spec->max_restarts);
	write_argv(spec, fp);
	if (spec->policy) {
		char *text = NULL;

		if (juno_policy_text(spec, &text))
			return -ENOMEM;
		juno_put_key_value(fp, "policy-data", text);
		free(text);
		if (spec->policy_root[0])
			juno_put_key_value(fp, "policy-root", spec->policy_root);
	}
	return ferror(fp) ? -EIO : 0;
}

int juno_spec_save(const juno_spec *spec, const char *path)
{
	FILE *fp = fopen(path, "we");
	int rc;

	if (!fp) {
		juno_seterr("%s: %s", path, strerror(errno));
		return -errno;
	}
	rc = juno_spec_write(spec, fp);
	if (fclose(fp) && !rc)
		rc = -EIO;
	return rc;
}

int juno_spec_save_at(const juno_spec *spec, int dir_fd, const char *name)
{
	char *text = NULL;
	size_t text_len = 0;
	FILE *mem = open_memstream(&text, &text_len);
	int rc;

	if (!mem)
		return -ENOMEM;
	rc = juno_spec_write(spec, mem);
	fclose(mem);
	if (!rc)
		rc = juno_put_file_at(dir_fd, name, text, text_len);
	free(text);
	return rc;
}
