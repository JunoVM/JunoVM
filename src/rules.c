/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */

/* What each backend refuses, as data: start-time validation walks these tables and `juno probe
 * --keys` reads them, so the two cannot drift. */

#include "internal.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

#define SET(name, expr) static bool name(const juno_spec *s) { return (expr); }

SET(set_nll, s->nll)
SET(set_apparmor, s->apparmor && !s->apparmor_opt)
SET(set_keepcaps, s->keepcaps)
SET(set_sc_strict, s->seccomp == JUNO_SECCOMP_STRICT)
SET(set_sc_allowlist, s->seccomp == JUNO_SECCOMP_ALLOWLIST)
SET(set_sc_learn, s->seccomp == JUNO_SECCOMP_LEARN)
SET(set_sc_file, s->seccomp == JUNO_SECCOMP_FILE)
SET(set_sc_multi, s->seccomp == JUNO_SECCOMP_ALLOWLIST || s->seccomp == JUNO_SECCOMP_LEARN || s->seccomp == JUNO_SECCOMP_FILE)
SET(set_idmap_full, s->idmap_full)
SET(set_user, s->user_set)
SET(set_compat32, s->compat32)
SET(set_compat_pids, s->compat_pids)
SET(set_nesting, s->nesting)
SET(set_init_none, s->init == JUNO_INIT_NONE)
SET(set_nfds, s->nfds)
SET(set_delegate, s->delegate || s->deleg_cells || s->deleg_mem || s->deleg_pids || s->deleg_disk)
SET(set_parent, s->parent)
SET(set_disk, s->limit_set[JUNO_LIMIT_DISK])
SET(set_init_dump, s->init_dump_set)
SET(set_mem_fallback, s->mem_fallback)
SET(set_nofile, s->limit_set[JUNO_LIMIT_NOFILE])
SET(set_cpu_weight, s->limit_set[JUNO_LIMIT_CPU_WEIGHT])
SET(set_sizes, s->tmp_size || s->run_size || s->shm_size || s->tmpfs_size)
SET(set_run_size, s->run_size)
SET(set_snap_inc, s->nsnap_inc)
SET(set_egress, s->n_deny || s->n_allow)
SET(set_proxy, s->nproxy || s->nroutes || s->nrhdr || s->secret_source)
SET(set_overlay, s->root_kind == JUNO_ROOT_OVERLAY || s->nlayers)
SET(set_root_image, s->root_kind == JUNO_ROOT_IMAGE)
SET(set_root_dir, s->root_kind == JUNO_ROOT_DIR)
SET(set_net_host, s->net == JUNO_NET_HOST)
SET(set_net_shared, s->net == JUNO_NET_SHARED)
SET(set_nat_lan, s->net == JUNO_NET_NAT && (s->nat_lan || s->nat_host))
SET(set_tty, s->tty)

static bool set_mask(const juno_spec *s)
{
	for (int i = 0; i < s->nmounts; i++)
		if (s->mounts[i].kind == JUNO_MOUNT_MASK)
			return true;
	return false;
}

static bool set_bind_cow(const juno_spec *s)
{
	for (int i = 0; i < s->nmounts; i++)
		if (s->mounts[i].kind == JUNO_MOUNT_COW)
			return true;
	return false;
}

#define OTHER 1		/* refused for a reason other than being ns-only */
#define BOUNDARY "is ns-only (the VM is the boundary; use default or off)"
#define LAYERS "layer,root = overlay"
#define DELEG "delegate,delegate-max-cells,delegate-max-mem,delegate-max-pids,delegate-max-disk"

const struct juno_rule juno_qemu_rules[] = {
	{ "landlock", "is ns-only (rules cannot restrict a guest)", "landlock-ro,landlock-rw", set_nll, "landlock rules", 0 },
	{ "apparmor", "is ns-only (a profile cannot confine a guest)", "apparmor", set_apparmor, NULL, 0 },
	{ "keep-cap", "is ns-only", "keep-cap", set_keepcaps, NULL, 0 },
	{ "seccomp = strict", BOUNDARY, "seccomp = strict", set_sc_strict, "seccomp = strict", 0 },
	{ "seccomp = allowlist", BOUNDARY, "seccomp = allowlist", set_sc_allowlist, NULL, 0 },
	{ "seccomp = learn", BOUNDARY, "seccomp = learn", set_sc_learn, NULL, 0 },
	{ "seccomp = file", BOUNDARY, "seccomp = file", set_sc_file, NULL, 0 },
	{ "idmap = full", "is ns-only", "idmap = full", set_idmap_full, "idmap = full", 0 },
	{ "user", "is ns-only (the guest init runs as root)", "user", set_user, NULL, 0 },
	{ "compat32", "is ns-only", "compat32", set_compat32, NULL, 0 },
	{ "compat-pids", "is ns-only (pids come from the guest kernel)", "compat-pids", set_compat_pids, NULL, 0 },
	{ "nesting", "is ns-only", "nesting", set_nesting, NULL, 0 },
	{ "init = none", "is ns-only (the guest always runs juno-init)", "init = none", set_init_none, NULL, 0 },
	{ "pass_fd", "is ns-only (file descriptors cannot cross a VM)", "ns-cap", set_nfds, NULL, 0 },
	{ "delegate", "is ns-only", DELEG, set_delegate, NULL, 0 },
	{ "parent", "is ns-only", "parent", set_parent, NULL, 0 },
	{ "disk-max", "is ns-only for now (no guest disk meter)", "disk-max", set_disk, NULL, 0 },
	{ "init-dumpable", "is ns-only", "init-dumpable", set_init_dump, "init-dumpable", 0 },
	{ "mem-fallback", "is ns-only (no RLIMIT_AS fallback in a VM)", "mem-fallback", set_mem_fallback, NULL, 0 },
	{ "nofile", "is ns-only", "nofile", set_nofile, "nofile", 0 },
	{ "cpu-weight", "is ns-only (cgroup weight; use qemu.cpus)", "cpu-weight", set_cpu_weight, NULL, 0 },
	{ "tmp-size/run-size/shm-size/tmpfs-size", "are ns-only", "tmp-size,run-size,shm-size,tmpfs-size", set_sizes, NULL, 0 },
	{ "snapshot-include", "is ns-only", "snapshot-include", set_snap_inc, NULL, 0 },
	{ "egress-deny/egress-allow", "are ns-only (pasta rules)", "egress-deny,egress-allow", set_egress, NULL, 0 },
	{ "egress-proxy-allow/egress-route/secret-source", "are not supported yet",
	  "egress-proxy-allow,egress-route,egress-route-header,secret-source", set_proxy, NULL, OTHER },
	{ "root = overlay", "is ns-only (use root = dir:PATH or qemu.image)", LAYERS, set_overlay, NULL, 0 },
	{ "net = host", "is ns-only (use none or nat)", "net = host", set_net_host, NULL, 0 },
	{ "net = shared", "is ns-only (use none or nat)", "net = shared", set_net_shared, NULL, 0 },
	{ "mask", "is ns-only", "mask", set_mask, NULL, 0 },
	{ "bind-cow", "is ns-only", "bind-cow", set_bind_cow, NULL, 0 },
};
const size_t juno_qemu_nrules = sizeof juno_qemu_rules / sizeof *juno_qemu_rules;

/* docker.image is required: that check sits between these two tables */
const struct juno_rule juno_docker_root_rules[] = {
	{ "root = image", "is not loaded into docker; docker load the image and set docker.image = REF", "root = image", set_root_image, NULL, OTHER },
	{ "root = dir", "is ns/qemu-only (set docker.image = REF)", "root = dir", set_root_dir, NULL, OTHER },
	{ "root = overlay", "is ns-only (set docker.image = REF)", LAYERS, set_overlay, NULL, 0 },
};
const size_t juno_docker_nroot_rules = sizeof juno_docker_root_rules / sizeof *juno_docker_root_rules;

const struct juno_rule juno_docker_rules[] = {
	{ "tty", "is not supported yet", NULL, set_tty, NULL, OTHER },
	{ "landlock", "is ns-only", "landlock-ro,landlock-rw", set_nll, "landlock rules", 0 },
	{ "apparmor", "is ns-only (docker applies its own profile)", "apparmor", set_apparmor, NULL, 0 },
	{ "keep-cap", "is ns-only (the container drops every capability)", "keep-cap", set_keepcaps, NULL, 0 },
	{ "seccomp = strict", "is ns-only (docker's default profile applies)", "seccomp = strict", set_sc_strict, "seccomp = strict", 0 },
	{ "seccomp = allowlist/learn/file", "is ns-only (docker's default profile applies)",
	  "seccomp = allowlist,seccomp = learn,seccomp = file", set_sc_multi, NULL, 0 },
	{ "idmap = full", "is ns-only", "idmap = full", set_idmap_full, "idmap = full", 0 },
	{ "compat32", "is ns-only", "compat32", set_compat32, NULL, 0 },
	{ "compat-pids", "is ns-only", "compat-pids", set_compat_pids, NULL, 0 },
	{ "nesting", "is ns-only", "nesting", set_nesting, NULL, 0 },
	{ "pass_fd", "is ns-only (file descriptors cannot reach a container through the CLI)", "ns-cap", set_nfds, NULL, 0 },
	{ "delegate", "is ns-only", DELEG, set_delegate, NULL, 0 },
	{ "parent", "is ns-only", "parent", set_parent, NULL, 0 },
	{ "disk-max", "is ns-only", "disk-max", set_disk, NULL, 0 },
	{ "init-dumpable", "is ns-only", "init-dumpable", set_init_dump, "init-dumpable", 0 },
	{ "mem-fallback", "is ns-only", "mem-fallback", set_mem_fallback, NULL, 0 },
	{ "run-size", "is ns-only", "run-size", set_run_size, NULL, 0 },
	{ "snapshot-include", "is ns-only", "snapshot-include", set_snap_inc, NULL, 0 },
	{ "egress-deny/egress-allow", "are ns-only (pasta rules)", "egress-deny,egress-allow", set_egress, NULL, 0 },
	{ "egress-proxy-allow/egress-route/secret-source", "are ns-only",
	  "egress-proxy-allow,egress-route,egress-route-header,secret-source", set_proxy, NULL, 0 },
	{ "net = host", "is ns-only (use none or nat)", "net = host", set_net_host, NULL, 0 },
	{ "net = shared", "is ns-only (use none or nat)", "net = shared", set_net_shared, NULL, 0 },
	{ "net = nat:lan / nat:host", "is ns-only", "net = nat:lan,net = nat:host", set_nat_lan, NULL, 0 },
	{ "mask", "is ns-only", "mask", set_mask, NULL, 0 },
	{ "bind-cow", "is ns-only", "bind-cow", set_bind_cow, NULL, 0 },
};
const size_t juno_docker_nrules = sizeof juno_docker_rules / sizeof *juno_docker_rules;

int juno_rules_check(const struct juno_rule *rules, size_t n, const juno_spec *s,
		     int (*refuse)(const char *key, const char *why), bool (*preset)(const juno_spec *s, const char *what))
{
	for (size_t i = 0; i < n; i++) {
		const struct juno_rule *r = &rules[i];

		if (r->set(s) && !(r->caveat && preset(s, r->caveat)))
			return refuse(r->key, r->why);
	}
	return 0;
}

/* the chroot keys: ns-only on every other backend */
static const struct { const char *key; } chroot_keys[] = {
	{ "mount" }, { "userspec" }, { "groups" }, { "host-ns" }, { "proc" }, { "sys" }, { "dev" },
	{ "pristine-root" }, { "ctty" }, { "seccomp = denylist" }, { "seccomp = abi" }, { "device" }, { "ns" },
};

static bool has_device(const juno_spec *s)
{
	for (int i = 0; i < s->nmounts; i++)
		if (s->mounts[i].flags & JUNO_MNT_DEVICE)
			return true;
	return false;
}

static bool chroot_set(const juno_spec *s, size_t i)
{
	bool set[] = { s->mount_ok, s->userspec[0], s->groups[0], s->host_ipc || s->host_uts, s->proc_mode,
		s->sys_mode, s->dev_mode, s->pristine_root, s->ctty_keep, s->seccomp == JUNO_SECCOMP_DENYLIST,
		s->seccomp == JUNO_SECCOMP_ABI, has_device(s), s->ns_child };

	return set[i];
}

int juno_chroot_opts_ns_only(const juno_spec *s)
{
	if (!strcmp(s->backend, "ns"))
		return 0;
	for (size_t i = 0; i < sizeof chroot_keys / sizeof *chroot_keys; i++) {
		if (chroot_set(s, i)) {
			juno_seterr("%s is ns-only", chroot_keys[i].key);
			return -EINVAL;
		}
	}
	return 0;
}

/* "ns-only", "refused" or "supported" for one report name on a backend */
static const char *key_status(const char *backend, const char *name)
{
	const struct juno_rule *tabs[3] = { NULL, NULL, NULL };
	size_t ns[3] = { 0, 0, 0 };
	size_t nname = strlen(name);

	if (!strcmp(backend, "qemu")) {
		tabs[0] = juno_qemu_rules;
		ns[0] = juno_qemu_nrules;
	} else if (!strcmp(backend, "docker")) {
		tabs[0] = juno_docker_root_rules;
		ns[0] = juno_docker_nroot_rules;
		tabs[1] = juno_docker_rules;
		ns[1] = juno_docker_nrules;
	}
	for (int t = 0; t < 3; t++) {
		for (size_t i = 0; i < ns[t]; i++) {
			const char *p = tabs[t][i].opts;

			while (p && *p) {
				const char *e = strchr(p, ',');
				size_t len = e ? (size_t)(e - p) : strlen(p);

				if (len == nname && !strncmp(p, name, len))
					return tabs[t][i].cls == OTHER ? "refused" : "ns-only";
				p += len + (e ? 1 : 0);
			}
		}
	}
	if (strcmp(backend, "ns")) {
		for (size_t i = 0; i < sizeof chroot_keys / sizeof *chroot_keys; i++)
			if (!strcmp(chroot_keys[i].key, name))
				return "ns-only";
	}
	for (int i = 0; i < QO_MAX; i++) {
		if (strcmp(juno_qemu_keys[i], name))
			continue;
		if (i < QO_QEMU_MAX)
			return strcmp(backend, "qemu") ? "refused" : "supported";
		return strcmp(backend, "docker") ? "refused" : "supported";
	}
	return "supported";
}

static int emit(char *buf, size_t len, size_t *used, const char *backend, const char *name)
{
	int n = snprintf(buf + *used, len - *used, "%s %s\n", name, key_status(backend, name));

	if (n < 0 || (size_t)n >= len - *used)
		return -ENOSPC;
	*used += (size_t)n;
	return 0;
}

static bool is_option(const char *name)
{
	for (size_t i = 0; juno_spec_option_key(i); i++)
		if (!strcmp(juno_spec_option_key(i), name))
			return true;
	return false;
}

/* the value-specific names ("seccomp = strict") are not spec keys of their own: listed after them */
static int emit_extra(char *buf, size_t len, size_t *used, const char *backend, const struct juno_rule *tab, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		const char *p = tab[i].opts;

		while (p && *p) {
			const char *e = strchr(p, ',');
			char name[64];
			size_t l = e ? (size_t)(e - p) : strlen(p);

			snprintf(name, sizeof name, "%.*s", (int)l, p);
			if (!is_option(name) && emit(buf, len, used, backend, name))
				return -ENOSPC;
			p += l + (e ? 1 : 0);
		}
	}
	return 0;
}

int juno_probe_keys(const char *backend, char *buf, size_t len)
{
	size_t used = 0;
	int rc = 0;

	if (!backend)
		backend = "ns";
	if (strcmp(backend, "ns") && strcmp(backend, "qemu") && strcmp(backend, "docker")) {
		juno_seterr("unknown backend '%s'", backend);
		return -EINVAL;
	}
	if (!len)
		return -ENOSPC;
	buf[0] = 0;
	for (size_t i = 0; juno_spec_option_key(i) && !rc; i++)
		rc = emit(buf, len, &used, backend, juno_spec_option_key(i));
	if (!strcmp(backend, "qemu"))
		rc = rc ?: emit_extra(buf, len, &used, backend, juno_qemu_rules, juno_qemu_nrules);
	if (!strcmp(backend, "docker")) {
		rc = rc ?: emit_extra(buf, len, &used, backend, juno_docker_root_rules, juno_docker_nroot_rules);
		rc = rc ?: emit_extra(buf, len, &used, backend, juno_docker_rules, juno_docker_nrules);
	}
	for (size_t i = 0; i < sizeof chroot_keys / sizeof *chroot_keys && !rc; i++)
		if (!is_option(chroot_keys[i].key))
			rc = emit(buf, len, &used, backend, chroot_keys[i].key);
	if (rc)
		juno_seterr("probe --keys: buffer too small");
	return rc;
}
