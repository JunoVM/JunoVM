/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* The qemu backend, dry-run only: it validates a spec and prints the command lines a boot would run.
 * Nothing here starts a process. @RUN@ and @CID@ are filled in by the real launcher. */
#include "internal.h"
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>

const char *const juno_qemu_keys[QO_MAX] = {
	"qemu.arch", "qemu.machine", "qemu.kernel", "qemu.initrd", "qemu.image", "qemu.share", "qemu.cpus",
};

#define DEFAULT_MEM_MIB 512
#define MIN_MEM_MIB 64
#define MAX_CPUS 256

static bool plain_path(const char *s)
{
	return s[0] == '/' && !strchr(s, ',') && !strchr(s, '\n');
}

int juno_qemu_set_opt(juno_spec *spec, int which, const char *value)
{
	char *copy;
	bool ok = false;

	switch (which) {
	case QO_ARCH:
		ok = !strcmp(value, "x86_64") || !strcmp(value, "aarch64");
		break;
	case QO_MACHINE:
		ok = *value != 0;
		for (const char *p = value; *p; p++)
			ok &= (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' || *p == '.';
		break;
	case QO_SHARE:
		ok = !strcmp(value, "virtiofs") || !strcmp(value, "9p");
		break;
	case QO_CPUS: {
		uint64_t n;

		ok = !juno_parse_number(value, &n) && n >= 1 && n <= MAX_CPUS;
		break;
	}
	default:
		ok = plain_path(value);
		break;
	}
	if (!ok)
		return -EINVAL;
	copy = strdup(value);
	if (!copy)
		return -ENOMEM;
	free(spec->qemu_opt[which]);
	spec->qemu_opt[which] = copy;
	return 0;
}

static int refuse(const char *key, const char *why)
{
	juno_seterr("qemu backend: '%s' %s", key, why);
	return -ENOTSUP;
}

/* Caveats of the validation being run: keys a preset set that a VM cannot apply, listed like the
 * probe's caveats instead of refused. Cleared by every qemu_validate call. */
static char preset_caveats[512];

static void add_caveat(const char *what)
{
	size_t used = strlen(preset_caveats);

	snprintf(preset_caveats + used, sizeof preset_caveats - used,
		 "caveat: %s not applied: the VM is the boundary\n", what);
}

/* A preset's own defaults must not make the qemu backend refuse: with a preset used the key is
 * accepted and listed as a caveat instead, without a preset every refusal stands. */
static bool preset_ok(const juno_spec *s, const char *what)
{
	if (!s->preset_used)
		return false;
	add_caveat(what);
	return true;
}

/* The caveats the last qemu_validate accepted (empty when it accepted none), NUL terminated;
 * the CLI lists them next to the probe's caveats. */
int juno_qemu_caveats(char *report, size_t len)
{
	if (!len)
		return 0;
	snprintf(report, len, "%s", preset_caveats);
	return (int)strlen(report);
}

/* ns-only keys are rejected; keys that are harmless inside a VM (seccomp default/off) are
 * accepted and listed as caveats instead. A preset sets some of the rejected keys itself, so a
 * preset used turns those refusals into caveats too ("not applied: the VM is the boundary"). */
static int qemu_validate(const juno_spec *s)
{
	preset_caveats[0] = 0;
	if (s->nll && !preset_ok(s, "landlock rules"))
		return refuse("landlock", "is ns-only (rules cannot restrict a guest)");
	/* apparmor-opt is optional everywhere and simply does not apply to a guest; a profile the
	 * spec requires cannot be enforced there, so the start is refused instead of ignored */
	if (s->apparmor && !s->apparmor_opt)
		return refuse("apparmor", "is ns-only (a profile cannot confine a guest)");
	if (s->keepcaps)
		return refuse("keep-cap", "is ns-only");
	if (s->seccomp == JUNO_SECCOMP_STRICT && !preset_ok(s, "seccomp = strict"))
		return refuse("seccomp = strict", "is ns-only (the VM is the boundary; use default or off)");
	if (s->seccomp == JUNO_SECCOMP_ALLOWLIST)
		return refuse("seccomp = allowlist", "is ns-only (the VM is the boundary; use default or off)");
	if (s->seccomp == JUNO_SECCOMP_LEARN)
		return refuse("seccomp = learn", "is ns-only (the VM is the boundary; use default or off)");
	if (s->seccomp == JUNO_SECCOMP_FILE)
		return refuse("seccomp = file", "is ns-only (the VM is the boundary; use default or off)");
	if (s->idmap_full && !preset_ok(s, "idmap = full"))
		return refuse("idmap = full", "is ns-only");
	if (s->user_set)
		return refuse("user", "is ns-only (the guest init runs as root)");
	if (s->compat32)
		return refuse("compat32", "is ns-only");
	if (s->compat_pids)
		return refuse("compat-pids", "is ns-only (pids come from the guest kernel)");
	if (s->nesting)
		return refuse("nesting", "is ns-only");
	if (s->init == JUNO_INIT_NONE)
		return refuse("init = none", "is ns-only (the guest always runs juno-init)");
	if (s->nfds)
		return refuse("pass_fd", "is ns-only (file descriptors cannot cross a VM)");
	if (s->delegate || s->deleg_cells || s->deleg_mem || s->deleg_pids || s->deleg_disk)
		return refuse("delegate", "is ns-only");
	if (s->parent)
		return refuse("parent", "is ns-only");
	if (s->limit_set[JUNO_LIMIT_DISK])
		return refuse("disk-max", "is ns-only for now (no guest disk meter)");
	if (s->init_dump_set && !preset_ok(s, "init-dumpable"))
		return refuse("init-dumpable", "is ns-only");
	if (s->mem_fallback)
		return refuse("mem-fallback", "is ns-only (no RLIMIT_AS fallback in a VM)");
	if (s->limit_set[JUNO_LIMIT_NOFILE] && !preset_ok(s, "nofile"))
		return refuse("nofile", "is ns-only");
	if (s->limit_set[JUNO_LIMIT_CPU_WEIGHT])
		return refuse("cpu-weight", "is ns-only (cgroup weight; use qemu.cpus)");
	if (s->tmp_size || s->run_size || s->shm_size || s->tmpfs_size)
		return refuse("tmp-size/run-size/shm-size/tmpfs-size", "are ns-only");
	if (s->nsnap_inc)
		return refuse("snapshot-include", "is ns-only");
	if (s->n_deny || s->n_allow)
		return refuse("egress-deny/egress-allow", "are ns-only (pasta rules)");
	if (s->nproxy || s->nroutes || s->nrhdr || s->secret_source)
		return refuse("egress-proxy-allow/egress-route/secret-source", "are not supported yet");
	if (s->root_kind == JUNO_ROOT_OVERLAY || s->nlayers)
		return refuse("root = overlay", "is ns-only (use root = dir:PATH or qemu.image)");
	if (s->net == JUNO_NET_HOST || s->net == JUNO_NET_SHARED)
		return refuse(s->net == JUNO_NET_HOST ? "net = host" : "net = shared", "is ns-only (use none or nat)");
	if (s->net == JUNO_NET_NAT && (s->nat_lan || s->nat_host))
		return refuse("net = nat:lan / nat:host", "is ns-only");
	if (s->npubs && s->net != JUNO_NET_NAT)
		return refuse("publish", "needs net = nat");
	for (int i = 0; i < s->nmounts; i++) {
		const struct juno_mount *m = &s->mounts[i];

		if (m->kind == JUNO_MOUNT_MASK)
			return refuse("mask", "is ns-only");
		if (m->kind == JUNO_MOUNT_COW)
			return refuse("bind-cow", "is ns-only");
		if (m->kind == JUNO_MOUNT_BIND && !plain_path(m->src))
			return refuse("bind", "source may not contain a comma or newline");
	}
	if (s->root_kind == JUNO_ROOT_DIR && !plain_path(s->root_path))
		return refuse("root", "path may not contain a comma or newline");
	if (s->qemu_opt[QO_IMAGE] && s->root_kind != JUNO_ROOT_HOST_RO)
		return refuse("qemu.image", "cannot combine with root = dir:PATH");
	return 0;
}

static void out_arg(FILE *out, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void out_arg(FILE *out, const char *fmt, ...)
{
	char buf[4096];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(buf, sizeof buf, fmt, ap);
	va_end(ap);
	for (const char *p = buf; *p; p++) {
		if (*p == '\n')
			fputs("\\n", out);
		else
			fputc(*p, out);
	}
	fputc('\n', out);
}

static const char *opt(const juno_spec *s, int which, const char *dflt)
{
	return s->qemu_opt[which] ? s->qemu_opt[which] : dflt;
}

static const char *host_arch(void)
{
	struct utsname u;

	return !uname(&u) && !strcmp(u.machine, "aarch64") ? "aarch64" : "x86_64";
}

struct share { const char *path; bool ro; char tag[16]; };

/* The command lines of one boot. ACCELS are the -accel options in try order: the
 * Linux backend passes kvm then tcg (qemu_dry_run below), the Windows backend
 * whpx then tcg (src/win/qemu_win.c). Everything else is host neutral. */
int juno_qemu_dry_run(const juno_spec *s, FILE *out, const char *const *accels)
{
	const char *arch = opt(s, QO_ARCH, host_arch());
	const char *machine = opt(s, QO_MACHINE, !strcmp(arch, "aarch64") ? "virt" : "microvm");
	const char *bus = !strcmp(machine, "microvm") ? "device" : "pci";
	bool virtiofs = !strcmp(opt(s, QO_SHARE, "virtiofs"), "virtiofs");
	const char *image = s->qemu_opt[QO_IMAGE];
	struct share *sh;
	int nsh = 0;
	uint64_t mib = DEFAULT_MEM_MIB;

	if (!s->qemu_opt[QO_KERNEL] || !s->qemu_opt[QO_INITRD]) {
		juno_seterr("qemu backend: qemu.kernel and qemu.initrd are required (direct kernel boot)");
		return -EINVAL;
	}
	if (!s->argv || !s->argv[0]) {
		juno_seterr("spec: no command given");
		return -EINVAL;
	}
	if (s->limit_set[JUNO_LIMIT_MEMORY]) {
		mib = (s->limit[JUNO_LIMIT_MEMORY] + (1u << 20) - 1) >> 20;
		if (mib < MIN_MEM_MIB)
			mib = MIN_MEM_MIB;
	}

	sh = calloc((size_t)s->nmounts + 1, sizeof *sh);
	if (!sh)
		return -ENOMEM;
	if (!image) {
		sh[nsh].path = s->root_kind == JUNO_ROOT_DIR ? s->root_path : "/";
		sh[nsh].ro = s->root_kind != JUNO_ROOT_DIR;
		snprintf(sh[nsh++].tag, sizeof sh->tag, "root");
	}
	for (int i = 0; i < s->nmounts; i++) {
		if (s->mounts[i].kind != JUNO_MOUNT_BIND)
			continue;
		sh[nsh].path = s->mounts[i].src;
		sh[nsh].ro = s->mounts[i].flags & JUNO_MNT_RO;
		snprintf(sh[nsh++].tag, sizeof sh->tag, "m%d", i);
	}

	if (image) {
		fputs("# prepare\n", out);
		out_arg(out, "qemu-img");
		out_arg(out, "create");
		out_arg(out, "-f");
		out_arg(out, "qcow2");
		out_arg(out, "-b");
		out_arg(out, "%s", image);
		out_arg(out, "-F");
		out_arg(out, "qcow2");
		out_arg(out, "@RUN@/root.qcow2");
		fputc('\n', out);
	}
	if (virtiofs) {
		for (int i = 0; i < nsh; i++) {
			fprintf(out, "# share %s\n", sh[i].tag);
			out_arg(out, "virtiofsd");
			out_arg(out, "--socket-path=@RUN@/fs-%s.sock", sh[i].tag);
			out_arg(out, "--shared-dir=%s", sh[i].path);
			out_arg(out, "--sandbox=none");
			if (sh[i].ro)
				out_arg(out, "--readonly");
			fputc('\n', out);
		}
	}

	fputs("# boot\n", out);
	out_arg(out, "qemu-system-%s", arch);
	out_arg(out, "-M");
	out_arg(out, "%s", machine);
	for (const char *const *a = accels; *a; a++) {
		out_arg(out, "-accel");
		out_arg(out, "%s", *a);
	}
	out_arg(out, "-cpu");
	out_arg(out, "max");
	out_arg(out, "-nodefaults");
	out_arg(out, "-no-user-config");
	out_arg(out, "-no-reboot");
	out_arg(out, "-display");
	out_arg(out, "none");
	out_arg(out, "-serial");
	out_arg(out, "stdio");
	out_arg(out, "-monitor");
	out_arg(out, "none");
	out_arg(out, "-qmp");
	out_arg(out, "unix:@RUN@/qmp.sock,server,nowait");
	out_arg(out, "-m");
	out_arg(out, "%lluM", (unsigned long long)mib);
	out_arg(out, "-smp");
	out_arg(out, "%s", opt(s, QO_CPUS, "1"));
	if (virtiofs && nsh) {
		out_arg(out, "-object");
		out_arg(out, "memory-backend-memfd,id=mem0,size=%lluM,share=on", (unsigned long long)mib);
		out_arg(out, "-numa");
		out_arg(out, "node,memdev=mem0");
	}
	out_arg(out, "-kernel");
	out_arg(out, "%s", s->qemu_opt[QO_KERNEL]);
	out_arg(out, "-initrd");
	out_arg(out, "%s", s->qemu_opt[QO_INITRD]);
	out_arg(out, "-append");
	if (image)
		out_arg(out, "console=ttyS0 panic=-1 reboot=k init=/juno-init root=/dev/vda rw");
	else
		out_arg(out, "console=ttyS0 panic=-1 reboot=k init=/juno-init root=root rootfstype=%s %s",
			virtiofs ? "virtiofs" : "9p", sh[0].ro ? "ro" : "rw");
	if (image) {
		out_arg(out, "-drive");
		out_arg(out, "file=@RUN@/root.qcow2,if=none,id=root,format=qcow2");
		out_arg(out, "-device");
		out_arg(out, "virtio-blk-%s,drive=root", bus);
	}
	for (int i = 0; i < nsh; i++) {
		if (virtiofs) {
			out_arg(out, "-chardev");
			out_arg(out, "socket,id=chr-%s,path=@RUN@/fs-%s.sock", sh[i].tag, sh[i].tag);
			out_arg(out, "-device");
			out_arg(out, "vhost-user-fs-%s,chardev=chr-%s,tag=%s", bus, sh[i].tag, sh[i].tag);
		} else {
			out_arg(out, "-fsdev");
			out_arg(out, "local,id=fs-%s,path=%s,security_model=none%s", sh[i].tag, sh[i].path,
				sh[i].ro ? ",readonly=on" : "");
			out_arg(out, "-device");
			out_arg(out, "virtio-9p-%s,fsdev=fs-%s,mount_tag=%s", bus, sh[i].tag, sh[i].tag);
		}
	}
	out_arg(out, "-device");
	out_arg(out, "vhost-vsock-%s,guest-cid=@CID@", bus);
	if (s->net == JUNO_NET_NAT) {
		char fwd[1024] = "";
		size_t used = 0;

		for (int i = 0; i < s->npubs; i++) {
			const char *p = s->pubs[i];
			unsigned a, b, c, d, hp, cp;
			int n;

			if (sscanf(p, "%u.%u.%u.%u:%u:%u", &a, &b, &c, &d, &hp, &cp) == 6)
				n = snprintf(fwd + used, sizeof fwd - used, ",hostfwd=tcp:%u.%u.%u.%u:%u-:%u", a, b, c, d, hp, cp);
			else if (sscanf(p, "%u:%u", &hp, &cp) == 2)
				n = snprintf(fwd + used, sizeof fwd - used, ",hostfwd=tcp:127.0.0.1:%u-:%u", hp, cp);
			else
				n = 0;
			if (n < 0 || (size_t)n >= sizeof fwd - used)
				break;
			used += (size_t)n;
		}
		out_arg(out, "-netdev");
		out_arg(out, "user,id=net0,ipv4=on,ipv6=off%s", fwd);
		out_arg(out, "-device");
		out_arg(out, "virtio-net-%s,netdev=net0", bus);
	}
	fputc('\n', out);

	fputs("# guest (sent over vsock)\n", out);
	out_arg(out, "hostname=%s", s->hostname ? s->hostname : "juno");
	out_arg(out, "cwd=%s", s->cwd ? s->cwd : "/");
	out_arg(out, "net=%s", s->net == JUNO_NET_NAT ? "nat" : "none");
	out_arg(out, "tty=%s", s->tty ? "yes" : "no");
	if (s->limit_set[JUNO_LIMIT_PIDS])
		out_arg(out, "pids=%llu", (unsigned long long)s->limit[JUNO_LIMIT_PIDS]);
	if (s->limit_set[JUNO_LIMIT_TIMEOUT_MS])
		out_arg(out, "timeout-ms=%llu (host side)", (unsigned long long)s->limit[JUNO_LIMIT_TIMEOUT_MS]);
	for (int i = 0; i < nsh; i++) {
		if (!strcmp(sh[i].tag, "root"))
			continue;
		out_arg(out, "mount=%s:%s:%s", sh[i].tag, s->mounts[atoi(sh[i].tag + 1)].dst, sh[i].ro ? "ro" : "rw");
	}
	for (int i = 0; i < s->nmounts; i++) {
		if (s->mounts[i].kind == JUNO_MOUNT_TMPFS)
			out_arg(out, "tmpfs=%s", s->mounts[i].dst);
	}
	for (int i = 0; i < s->nenv; i++)
		out_arg(out, "env=%s", s->env[i]);
	for (char *const *a = s->argv; *a; a++)
		out_arg(out, "argv=%s", *a);
	free(sh);
	return 0;
}

static int qemu_dry_run(const juno_spec *s, FILE *out)
{
	static const char *const accels[] = { "kvm", "tcg", NULL };

	return juno_qemu_dry_run(s, out, accels);
}

static int qemu_probe(char *report, size_t len)
{
	snprintf(report, len,
		"backend: qemu (dry-run only: command lines are generated, nothing boots)\n"
		"caveat: no seccomp or landlock inside the guest; the VM is the boundary (seccomp = default/off accepted and ignored)\n"
		"caveat: fd passing is copied as streams; pass_fd is rejected\n"
		"caveat: host-ro root shares the host / read-only; overlay roots, masks, nesting, user, idmap, keep-cap are rejected\n"
		"caveat: net = nat only (user-mode); nat:lan, nat:host, host and shared are rejected; publish becomes hostfwd\n"
		"caveat: egress policy, proxy routes and secrets are not available yet\n"
		"caveat: pids and the working environment are enforced by the guest init, timeout and restart by the host\n"
		"caveat: memory is -m (minimum 64M, default 512M); cpu-weight and nofile are rejected, use qemu.cpus\n"
		"caveat: disk-max, init-dumpable and parent are rejected (ns-only)\n"
		"caveat: virtiofs needs virtiofsd on the host; qemu.share = 9p works without it\n");
	return 0;
}

static int qemu_start(const juno_spec *s, juno_cell *c)
{
	(void)s;
	(void)c;
	juno_seterr("qemu backend: booting is not implemented yet; use --dry-run");
	return -ENOTSUP;
}

const struct juno_backend juno_qemu_backend = {
	.name = "qemu",
	.probe = qemu_probe,
	.start = qemu_start,
	.validate = qemu_validate,
	.dry_run = qemu_dry_run,
};
