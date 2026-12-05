/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* The qemu backend: it validates a spec and prints the command lines a boot would run (dry run),
 * and boots them behind the experimental guard JUNO_QEMU_BOOT=1. @RUN@ is filled in by the
 * launcher (qemu_start below) with the per-cell run directory. */
#include "internal.h"
#include "image.h"
#include "qexec.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#ifndef _WIN32		/* the boot path is the Linux host's: MinGW has none of these headers */
#include <poll.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include "ns/ns.h"
#endif

const char *const juno_qemu_keys[QO_MAX] = {
	"qemu.arch", "qemu.machine", "qemu.kernel", "qemu.initrd", "qemu.image", "qemu.share", "qemu.cpus",
	"qemu.image-cache", "qemu.host-cell", "qemu.inner", "docker.image",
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
	case QO_IMAGE_CACHE:
	case QO_HOST_CELL:
		ok = !strcmp(value, "on") || !strcmp(value, "off");
		break;
	case QO_INNER:
		ok = !strcmp(value, "ns") || !strcmp(value, "off");
		break;
	case QO_DOCKER_IMAGE:	/* a reference in the local daemon: name[:tag][@digest] */
		ok = *value && *value != '-' && strlen(value) < 256;
		for (const char *p = value; *p; p++)
			ok &= (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
			      strchr("._-/:@", *p);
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
static _Thread_local char preset_caveats[512];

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

/* The guest's /cfg/run file is one key=value per line and every command line argument is one
 * line of the dry run: a newline in any of them would cut the text in half. */
static int newline_refused(const char *name)
{
	juno_seterr("qemu backend: %s contains a newline", name);
	return -EINVAL;
}

/* ns-only keys are rejected; keys that are harmless inside a VM (seccomp default/off) are
 * accepted and listed as caveats instead. A preset sets some of the rejected keys itself, so a
 * preset used turns those refusals into caveats too ("not applied: the VM is the boundary"). */
static int qemu_validate(const juno_spec *s)
{
	preset_caveats[0] = 0;
	if (s->qemu_opt[QO_DOCKER_IMAGE])
		return refuse("docker.image", "belongs to the docker backend");
	for (char *const *a = s->argv; a && *a; a++)
		if (strchr(*a, '\n'))
			return newline_refused("argv");
	for (int i = 0; i < s->nenv; i++)
		if (strchr(s->env[i], '\n'))
			return newline_refused("env");
	if (s->cwd && strchr(s->cwd, '\n'))
		return newline_refused("cwd");
	if (s->hostname && strchr(s->hostname, '\n'))
		return newline_refused("hostname");
	for (int i = 0; i < s->nmounts; i++) {
		const struct juno_mount *m = &s->mounts[i];

		if ((m->src && strchr(m->src, '\n')) || (m->dst && strchr(m->dst, '\n')))
			return newline_refused("mount");
	}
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
		return refuse("qemu.image", "cannot combine with root = dir:PATH or image:NAME");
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

struct share { const char *path; bool ro, xattr; char tag[16]; };

#define HOST_ROOT_AT "/.juno-host"	/* the host / in the host cell, for the root share */
#define JUNO_AT "/.juno-bin"		/* the juno binary in the host cell */
#define QEMU_SANDBOX "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"

/* a real boot builds the squashfs cache; a dry run only names it */
static bool sqfs_build;

/* The image layers as cached squashfs disks, top first: false (and a note when a build failed)
 * means the layers go as shares. */
static bool layer_disks(const juno_spec *s, const struct juno_image *img, char ***out)
{
#ifdef _WIN32
	(void)s; (void)img; (void)out;
	return false;
#else
	const char *cache = opt(s, QO_IMAGE_CACHE, "on");
	char **v, path[4096];

	if (!img->nlayers || !strcmp(cache, "off") || !juno_image_sqfs_tool())
		return false;
	if (!(v = calloc((size_t)img->nlayers, sizeof *v)))
		return false;
	for (int i = 0; i < img->nlayers; i++) {
		int rc = juno_image_sqfs(img->layers[i], path, sizeof path, sqfs_build);

		if (rc || !plain_path(path) || !(v[i] = strdup(path))) {
			if (rc && sqfs_build)
				fprintf(stderr, "juno: squashfs cache: %s; using layer shares\n", rc == -EIO ? juno_error() : strerror(-rc));
			while (i >= 0)
				free(v[i--]);
			free(v);
			return false;
		}
	}
	*out = v;
	return true;
#endif
}

/* The command lines of one boot. ACCELS are the -accel options in try order: the
 * Linux backend passes kvm then tcg (qemu_dry_run below), the Windows backend
 * whpx then tcg (src/win/qemu_win.c). Everything else is host neutral. */
static void host_cell_section(const juno_spec *s, FILE *out, const struct share *sh, int nsh,
			      const struct juno_image *img, char **disks);

/* The image's user as ids for the guest's uid=/gid= lines: the same resolver a spec's userspec
 * gets, run against the image's layers top first. Root or absent: no ids. */
static int image_user_ids(const juno_spec *s, const struct juno_image *img, int *uid, int *gid)
{
	struct juno_runas r;
	juno_spec tmp;
	int rc;

	*uid = *gid = 0;
	if (juno_image_user_is_root(img->user))
		return 0;
	tmp = *s;
	tmp.root_kind = JUNO_ROOT_OVERLAY;	/* in the image's layers, not in a root of its own */
	tmp.root_path = NULL;
	tmp.layers = img->layers;
	tmp.nlayers = img->nlayers;
	tmp.groups[0] = 0;
	snprintf(tmp.userspec, sizeof tmp.userspec, "%s", img->user);
	if ((rc = juno_resolve_runas(&tmp, &r)))
		return rc;
	*uid = r.uid;
	*gid = r.gid;
	return 0;
}

/* HOSTED: qemu and its share daemons run in an ns cell (qemu.host-cell, the Linux host only):
 * the host / share is bound at /.juno-host there, qemu sandboxes itself and a "# host cell"
 * section describes that cell. */
static int qemu_gen(const juno_spec *s, FILE *out, const char *const *accels, bool hosted)
{
	const char *arch = opt(s, QO_ARCH, host_arch());
	const char *machine = opt(s, QO_MACHINE, !strcmp(arch, "aarch64") ? "virt" : "q35");
	const char *bus = !strcmp(machine, "microvm") ? "device" : "pci";
	bool virtiofs = !strcmp(opt(s, QO_SHARE, "virtiofs"), "virtiofs");
	const char *image = s->qemu_opt[QO_IMAGE];
	struct share *sh;
	int nsh = 0;
	bool root_ro = true;
	uint64_t mib = DEFAULT_MEM_MIB;
	struct juno_image img = { 0 };
	char **disks = NULL;
	int nlayer_sh;
	char *const *argv = s->argv;
	const char *cwd = s->cwd;
	int uid = 0, gid = 0;
	int rc;

	if (!s->qemu_opt[QO_KERNEL] || !s->qemu_opt[QO_INITRD]) {
		juno_seterr("qemu backend: qemu.kernel and qemu.initrd are required (direct kernel boot)");
		return -EINVAL;
	}
	/* image root: its layers become read-only shares, its defaults fill what the spec leaves */
	if (s->root_kind == JUNO_ROOT_IMAGE) {
		if ((rc = juno_image_resolve(s->image, &img)))
			return rc;
		for (int i = 0; i < img.nlayers; i++)
			if (!plain_path(img.layers[i])) {
				juno_seterr("image %s: layer path may not contain a comma or newline", s->image);
				juno_image_free(&img);
				return -EINVAL;
			}
		if ((rc = image_user_ids(s, &img, &uid, &gid))) {
			juno_image_free(&img);
			return rc;
		}
		if ((!argv || !argv[0]) && img.nargv)
			argv = img.argv;
		if (!cwd)
			cwd = img.cwd;
	}
	if (!argv || !argv[0]) {
		juno_seterr("spec: no command given");
		juno_image_free(&img);
		return -EINVAL;
	}
	if (s->limit_set[JUNO_LIMIT_MEMORY]) {
		mib = (s->limit[JUNO_LIMIT_MEMORY] + (1u << 20) - 1) >> 20;
		if (mib < MIN_MEM_MIB)
			mib = MIN_MEM_MIB;
	}

	nlayer_sh = layer_disks(s, &img, &disks) ? 0 : img.nlayers;
	sh = calloc((size_t)s->nmounts + (size_t)img.nlayers + 2, sizeof *sh);
	if (!sh) {
		juno_image_free(&img);
		return -ENOMEM;
	}
	/* the cfg share carries /cfg/run to the guest and comes first */
	snprintf(sh[nsh].tag, sizeof sh->tag, "cfg");
	sh[nsh].path = "@RUN@/cfg";
	sh[nsh].ro = true;
	nsh++;
	for (int i = 0; i < nlayer_sh; i++) {
		sh[nsh].path = img.layers[i];
		sh[nsh].ro = sh[nsh].xattr = true;
		snprintf(sh[nsh++].tag, sizeof sh->tag, "l%d", i);
	}
	if (!image && !img.nlayers) {
		sh[nsh].path = s->root_kind == JUNO_ROOT_DIR ? s->root_path : hosted ? HOST_ROOT_AT : "/";
		sh[nsh].ro = s->root_kind != JUNO_ROOT_DIR;
		root_ro = sh[nsh].ro;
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
			if (sh[i].xattr)
				out_arg(out, "--xattr");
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
	if (hosted) {
		out_arg(out, "-sandbox");
		out_arg(out, QEMU_SANDBOX);
	}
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
	out_arg(out, "console=ttyS0 panic=-1 quiet rdinit=/init");
	if (image) {
		out_arg(out, "-drive");
		out_arg(out, "file=@RUN@/root.qcow2,if=none,id=root,format=qcow2");
		out_arg(out, "-device");
		out_arg(out, "virtio-blk-%s,drive=root", bus);
	}
	for (int i = 0; disks && i < img.nlayers; i++) {
		out_arg(out, "-drive");
		out_arg(out, "file=%s,if=none,id=l%d,format=raw,readonly=on", disks[i], i);
		out_arg(out, "-device");
		out_arg(out, "virtio-blk-%s,drive=l%d", bus, i);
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
	/* the exec port: commands into the running guest (src/qexec.h) */
	out_arg(out, "-device");
	out_arg(out, "virtio-serial-%s", bus);
	out_arg(out, "-chardev");
	out_arg(out, "socket,id=exec,path=@RUN@/exec.sock,server=on,wait=off");
	out_arg(out, "-device");
	out_arg(out, "virtserialport,chardev=exec,name=" QX_PORT);
	if (s->net == JUNO_NET_NAT) {
		char fwd[1024] = "";
		size_t used = 0;

		for (int i = 0; i < s->npubs; i++) {
			const char *p = s->pubs[i];
			unsigned a, b, c, d, hp, cp;
			int n;

			/* hosted: the host cell publishes ADDR:H to its own 127.0.0.1:H */
			if (hosted && (sscanf(p, "%u.%u.%u.%u:%u:%u", &a, &b, &c, &d, &hp, &cp) == 6 ||
				       sscanf(p, "%u:%u", &hp, &cp) == 2))
				n = snprintf(fwd + used, sizeof fwd - used, ",hostfwd=tcp:127.0.0.1:%u-:%u", hp, cp);
			else if (sscanf(p, "%u.%u.%u.%u:%u:%u", &a, &b, &c, &d, &hp, &cp) == 6)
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
		out_arg(out, "user,id=net0,ipv4=on,ipv6=off,net=10.0.3.0/24,host=10.0.3.2,dns=10.0.3.3%s",
			fwd);
		out_arg(out, "-device");
		out_arg(out, "virtio-net-%s,netdev=net0", bus);
	}
	fputc('\n', out);

	/* the guest init reads this file from the cfg share; one key=value per line */
	fputs("# cfg (the file /cfg/run in the guest)\n", out);
	out_arg(out, "hostname=%s", s->hostname ? s->hostname : "juno");
	out_arg(out, "cwd=%s", cwd ? cwd : "/");
	out_arg(out, "net=%s", s->net == JUNO_NET_NAT ? "nat" : "none");
	out_arg(out, "tty=%s", s->tty ? "yes" : "no");
	if (s->limit_set[JUNO_LIMIT_PIDS])
		out_arg(out, "pids=%llu", (unsigned long long)s->limit[JUNO_LIMIT_PIDS]);
	out_arg(out, "share=%s", opt(s, QO_SHARE, "virtiofs"));
	if (!strcmp(opt(s, QO_INNER, "off"), "ns"))
		out_arg(out, "inner=ns");
	if (image)
		out_arg(out, "root=blk:/dev/vda:rw");
	else if (img.nlayers)
		out_arg(out, "root=overlay:%d%s", img.nlayers, disks ? ":blk" : "");
	else
		out_arg(out, "root=root:%s", root_ro ? "ro" : "rw");
	for (int i = 0; i < nsh; i++) {
		if (sh[i].tag[0] != 'm')
			continue;
		out_arg(out, "mount=%s:%s:%s", sh[i].tag, s->mounts[atoi(sh[i].tag + 1)].dst, sh[i].ro ? "ro" : "rw");
	}
	for (int i = 0; i < s->nmounts; i++) {
		if (s->mounts[i].kind == JUNO_MOUNT_TMPFS)
			out_arg(out, "tmpfs=%s", s->mounts[i].dst);
	}
	/* the image's env first: the guest sets them in order, so the spec's win */
	for (int i = 0; i < img.nenv; i++)
		if (!strchr(img.env[i], '\n'))
			out_arg(out, "env=%s", img.env[i]);
	for (int i = 0; i < s->nenv; i++)
		out_arg(out, "env=%s", s->env[i]);
	/* the image's user, resolved on the host: the guest init drops the payload to it */
	if (uid || gid) {
		out_arg(out, "uid=%d", uid);
		out_arg(out, "gid=%d", gid);
	}
	for (char *const *a = argv; *a; a++)
		out_arg(out, "argv=%s", *a);
	if (hosted)
		host_cell_section(s, out, sh, nsh, &img, disks);
	free(sh);
	for (int i = 0; disks && i < img.nlayers; i++)
		free(disks[i]);
	free(disks);
	juno_image_free(&img);
	return 0;
}

int juno_qemu_dry_run(const juno_spec *s, FILE *out, const char *const *accels)
{
	return qemu_gen(s, out, accels, false);
}

/* qemu.host-cell: on unless the spec says off; a Windows host has no ns cell to run it in */
static bool host_cell_on(const juno_spec *s)
{
#ifdef _WIN32
	(void)s;
	return false;
#else
	return strcmp(opt(s, QO_HOST_CELL, "on"), "off") != 0;
#endif
}

/* bind-ro/bind-rw PATH: PATH at the same place in the host cell. The other lines: root, juno (the
 * binary bound ro there), dev (bound rw when the boot uses it), host-root (the host / bound ro
 * there), landlock-ro/-rw, seccomp, net, publish, argv. */
static void host_cell_section(const juno_spec *s, FILE *out, const struct share *sh, int nsh,
			      const struct juno_image *img, char **disks)
{
	bool host_root = false;

	fputc('\n', out);
	fputs("# host cell (qemu and its share daemons run in this ns cell)\n", out);
	out_arg(out, "root=host-ro");
	out_arg(out, "juno=" JUNO_AT);
	out_arg(out, "bind-rw=@RUN@");
	out_arg(out, "dev=/dev/kvm");
	out_arg(out, "bind-ro=%s", s->qemu_opt[QO_KERNEL]);
	out_arg(out, "bind-ro=%s", s->qemu_opt[QO_INITRD]);
	if (s->qemu_opt[QO_IMAGE])
		out_arg(out, "bind-ro=%s", s->qemu_opt[QO_IMAGE]);
	for (int i = 0; disks && i < img->nlayers; i++)
		out_arg(out, "bind-ro=%s", disks[i]);
	for (int i = 0; i < nsh; i++) {
		if (!strcmp(sh[i].tag, "cfg"))
			continue;
		if (!strcmp(sh[i].path, HOST_ROOT_AT)) {
			host_root = true;
			continue;
		}
		out_arg(out, "%s=%s", sh[i].ro ? "bind-ro" : "bind-rw", sh[i].path);
	}
	if (host_root)
		out_arg(out, "host-root=" HOST_ROOT_AT);
	out_arg(out, "landlock-ro=/");
	out_arg(out, "landlock-rw=@RUN@");
	out_arg(out, "landlock-rw=/dev/null");	/* qemu's lock probe opens it read-write */
	for (int i = 0; i < nsh; i++)
		if (!sh[i].ro)
			out_arg(out, "landlock-rw=%s", sh[i].path);
	out_arg(out, "seccomp=file:@RUN@/seccomp");
	/* the same nat mode: slirp's outbound from inside this cell reaches the host or the LAN */
	out_arg(out, "net=%s", s->net != JUNO_NET_NAT ? "none" :
		 s->nat_host ? "nat:host" : s->nat_lan ? "nat:lan" : "nat");
	for (int i = 0; i < s->npubs; i++) {
		unsigned a, b, c, d, hp, cp;

		if (sscanf(s->pubs[i], "%u.%u.%u.%u:%u:%u", &a, &b, &c, &d, &hp, &cp) == 6)
			out_arg(out, "publish=%u.%u.%u.%u:%u:%u", a, b, c, d, hp, hp);
		else if (sscanf(s->pubs[i], "%u:%u", &hp, &cp) == 2)
			out_arg(out, "publish=127.0.0.1:%u:%u", hp, hp);
	}
	out_arg(out, "argv=" JUNO_AT);
	out_arg(out, "argv=qemu-host");
	out_arg(out, "argv=@RUN@");
	out_arg(out, "argv=%llu", s->limit_set[JUNO_LIMIT_TIMEOUT_MS] ?
		(unsigned long long)s->limit[JUNO_LIMIT_TIMEOUT_MS] : 0ULL);
}

static int qemu_dry_run(const juno_spec *s, FILE *out)
{
	static const char *const accels[] = { "kvm", "tcg", NULL };

	return qemu_gen(s, out, accels, host_cell_on(s));
}

static int qemu_probe(char *report, size_t len)
{
	snprintf(report, len,
		"backend: qemu (boots behind JUNO_QEMU_BOOT=1; without it only the command lines are generated)\n"
		"caveat: qemu's stdout is the serial console: the guest writes there; exec runs one command at a time, without a tty\n"
		"caveat: no seccomp or landlock inside the guest; the VM is the boundary (seccomp = default/off accepted and ignored)\n"
		"caveat: fd passing is copied as streams; pass_fd is rejected\n"
		"caveat: host-ro root shares the host / read-only; image roots are an overlay in the guest; overlay roots, masks, nesting, user, idmap, keep-cap are rejected\n"
		"caveat: net = nat only (user-mode); nat:lan and nat:host give the host cell that mode (with qemu.host-cell = off they behave like nat), host and shared are rejected; publish becomes hostfwd\n"
		"caveat: the guest's nat interface is 10.0.3.15/24, gateway 10.0.3.2, DNS 10.0.3.3 (IPv4 only); in the host cell the cell's nat policy applies, with qemu.host-cell = off 10.0.3.2 is the host's loopback\n"
		"caveat: egress policy, proxy routes and secrets are ns-only: a guest is not a namespace\n"
		"caveat: pids and the working environment are enforced by the guest init, timeout and restart by the host\n"
		"caveat: the payload is guest root unless qemu.inner = ns (an ns cell in the guest, root only in its own user namespace)\n"
		"caveat: memory is -m (minimum 64M, default 512M); cpu-weight and nofile are rejected, use qemu.cpus\n"
		"caveat: disk-max, init-dumpable and parent are rejected (ns-only)\n"
		"caveat: qemu, virtiofsd and qemu-img run in an ns cell (qemu.host-cell = off runs them on the host): host root read-only, the run directory and the shares' paths bound, /dev/kvm, Landlock, seccomp, qemu -sandbox; a host-ro root shares the host / read-only from /.juno-host, $HOME included\n"
		"caveat: virtiofs needs virtiofsd on the host (PATH, /usr/libexec or /usr/lib/qemu); qemu.share = 9p works without it\n");
	return 0;
}

/* ==================== a real boot (the Linux host) ====================
 * JUNO_QEMU_BOOT=1 turns the dry run into a boot: the run directory and the /cfg/run file are
 * written here, then a supervisor child starts virtiofsd and qemu from the very command lines the
 * dry run prints (same generator, parsed section by section) and carries qemu's console out.
 * Everything below is the Linux host's; a Windows host boots through src/win/qemu_win.c. */
#ifndef _WIN32

/* The supervisor asks the boot to end instead of ending itself: it still has daemons and a run
 * directory to clean up. SIGTERM, SIGINT and SIGHUP all say the same thing. */
static volatile sig_atomic_t sup_stop;

static void sup_stop_handler(int sig)
{
	(void)sig;
	sup_stop = 1;
}

/* A run directory is ours when its name is one we made: nothing else is ever removed. */
static bool rundir_ours(const char *dir)
{
	const char *base = strrchr(dir, '/');

	return !strncmp(base ? base + 1 : dir, "juno-q.", 7);
}

/* Remove a run directory: every file in it (sockets, the qcow2), cfg/ with its config, then the
 * directory itself. Symlinks are unlinked, never followed. */
static void rm_rundir(const char *dir)
{
	DIR *d;
	struct dirent *e;

	if (!dir || !rundir_ours(dir) || !(d = opendir(dir)))
		return;
	while ((e = readdir(d))) {
		char path[700];
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		if (snprintf(path, sizeof path, "%s/%s", dir, e->d_name) >= (int)sizeof path)
			continue;
		if (lstat(path, &st) < 0)
			continue;
		if (S_ISDIR(st.st_mode)) {	/* only cfg/ is ever a directory here */
			DIR *sub = opendir(path);
			struct dirent *f;

			if (sub) {
				while ((f = readdir(sub))) {
					char inner[760];

					if (!strcmp(f->d_name, ".") || !strcmp(f->d_name, ".."))
						continue;
					if (snprintf(inner, sizeof inner, "%s/%s", path, f->d_name) < (int)sizeof inner)
						unlink(inner);
				}
				closedir(sub);
			}
			rmdir(path);
		} else {
			unlink(path);
		}
	}
	closedir(d);
	rmdir(dir);
}

/* The run directory of one cell: $XDG_RUNTIME_DIR/juno-q.XXXXXX when the whole path stays short
 * enough for a socket, /tmp/juno-q.XXXXXX otherwise. mkdtemp creates it 0700. */
static int make_rundir(char *out, size_t len)
{
	char tmpl[128];
	const char *xdg = getenv("XDG_RUNTIME_DIR");
	int n;

	if (xdg && *xdg == '/' && !strchr(xdg, '\n')) {
		n = snprintf(tmpl, sizeof tmpl, "%s/juno-q.XXXXXX", xdg);
/* a socket path stops at 107 bytes: keep the whole directory well below that */
		if (n > 0 && n < 90 && mkdtemp(tmpl)) {
			snprintf(out, len, "%s", tmpl);
			return 0;
		}
	}
	n = snprintf(tmpl, sizeof tmpl, "/tmp/juno-q.XXXXXX");
	if (n <= 0 || n >= (int)sizeof tmpl) {
		juno_seterr("qemu backend: run directory path too long");
		return -ENAMETOOLONG;
	}
	if (!mkdtemp(tmpl)) {
		juno_seterr("qemu backend: run directory: %s", strerror(errno));
		return -errno;
	}
	snprintf(out, len, "%s", tmpl);
	return 0;
}

/* The command lines of the boot: the dry run's own generator, with the accelerators this host can
 * really use (kvm first only when /dev/kvm is openable for read and write, tcg otherwise). */
static int qemu_commands(const juno_spec *s, char **text, bool hosted)
{
	static const char *const kvm[] = { "kvm", "tcg", NULL };
	static const char *const tcg[] = { "tcg", NULL };
	char *buf = NULL;
	size_t size = 0;
	FILE *mem = open_memstream(&buf, &size);
	int rc;

	if (!mem)
		return -errno;
	sqfs_build = true;
	rc = qemu_gen(s, mem, access("/dev/kvm", R_OK | W_OK) == 0 ? kvm : tcg, hosted);
	sqfs_build = false;
	if (fclose(mem) && !rc) {
		rc = -errno;
		juno_seterr("qemu backend: command lines: %s", strerror(-rc));
	}
	if (rc) {
		free(buf);
		return rc;
	}
	*text = buf;
	return 0;
}

/* --- the sections of the generated text, one argument per line --- */

struct strs {
	char **v;		/* NULL-terminated, each a copy of one line */
	int n, cap;
};

static void strs_free(struct strs *s)
{
	for (int i = 0; i < s->n; i++)
		free(s->v[i]);
	free(s->v);
	memset(s, 0, sizeof *s);
}

static int strs_add(struct strs *s, const char *line)
{
	char *copy;

	if (s->n + 2 > s->cap) {		/* room for the item and the NULL */
		int cap = s->cap ? s->cap * 2 : 8;
		char **v = realloc(s->v, (size_t)cap * sizeof *v);

		if (!v)
			return -ENOMEM;
		s->v = v;
		s->cap = cap;
	}
	if (!(copy = strdup(line)))
		return -ENOMEM;
	s->v[s->n++] = copy;
	s->v[s->n] = NULL;
	return 0;
}

/* What a boot runs, in order: the sections the dry run printed. */
struct boot_cmds {
	struct strs prepare;	/* # prepare, empty when the spec has none */
	struct strs *shares;	/* # share TAG, the virtiofsd commands */
	int nshares;
	struct strs boot;	/* # boot, the qemu command */
	struct strs cfg;	/* # cfg: the lines of the guest's /cfg/run */
	struct strs host;	/* # host cell: the ns cell qemu runs in, empty without one */
};

static void free_sections(struct boot_cmds *b)
{
	strs_free(&b->prepare);
	strs_free(&b->boot);
	strs_free(&b->cfg);
	strs_free(&b->host);
	for (int i = 0; i < b->nshares; i++)
		strs_free(&b->shares[i]);
	free(b->shares);
	memset(b, 0, sizeof *b);
}

enum sec { SEC_NONE, SEC_PREPARE, SEC_SHARE, SEC_BOOT, SEC_CFG, SEC_HOST };

/* Split the generated text into those sections: one line, one argument, no unescaping (a value
 * with a newline in it was refused by qemu_validate, so a line is never cut in half). */
static int parse_sections(char *text, struct boot_cmds *b)
{
	enum sec cur = SEC_NONE;
	char *line = text;
	int rc = 0;

	memset(b, 0, sizeof *b);
	for (; line && *line; ) {
		char *nl = strchr(line, '\n');

		if (nl)
			*nl = 0;
		if (!strncmp(line, "# share ", 8)) {
			struct strs *s = realloc(b->shares, (size_t)(b->nshares + 1) * sizeof *b->shares);

			if (!s) {
				rc = -ENOMEM;
				break;
			}
			b->shares = s;
			memset(&b->shares[b->nshares], 0, sizeof *b->shares);
			b->nshares++;
			cur = SEC_SHARE;
		} else if (!strcmp(line, "# prepare"))
			cur = SEC_PREPARE;
		else if (!strcmp(line, "# boot"))
			cur = SEC_BOOT;
		else if (!strncmp(line, "# cfg", 5))
			cur = SEC_CFG;
		else if (!strncmp(line, "# host cell", 11))
			cur = SEC_HOST;
		else if (!strncmp(line, "# ", 2))
			cur = SEC_NONE;		/* another section: not part of a boot */
		else if (!*line)
			cur = SEC_NONE;		/* a blank line ends the section */
		else {
			switch (cur) {
			case SEC_PREPARE: rc = strs_add(&b->prepare, line); break;
			case SEC_SHARE:   rc = strs_add(&b->shares[b->nshares - 1], line); break;
			case SEC_BOOT:     rc = strs_add(&b->boot, line); break;
			case SEC_CFG:      rc = strs_add(&b->cfg, line); break;
			case SEC_HOST:     rc = strs_add(&b->host, line); break;
			default: break;
			}
			if (rc)
				break;
		}
		line = nl ? nl + 1 : NULL;
	}
	if (rc) {
		free_sections(b);
		return rc;
	}
	if (!b->boot.n) {
		free_sections(b);
		juno_seterr("qemu backend: internal error: the boot command is missing");
		return -EIO;
	}
	return 0;
}

/* Replace @RUN@ with the run directory, in place of the line it came from. */
static int subst_run(struct strs *s, const char *run)
{
	size_t rl = strlen(run);

	for (int i = 0; i < s->n; i++) {
		const char *p = s->v[i];
		size_t len = strlen(p);
		int occ = 0;
		char *out, *w;

		for (; (p = strstr(p, "@RUN@")); p += 5)
			occ++;
		if (!occ)
			continue;
		if (!(out = malloc(len - 5 * (size_t)occ + rl * (size_t)occ + 1)))
			return -ENOMEM;
		w = out;
		for (p = s->v[i]; *p; ) {
			if (!strncmp(p, "@RUN@", 5)) {
				memcpy(w, run, rl);
				w += rl;
				p += 5;
			} else {
				*w++ = *p++;
			}
		}
		*w = 0;
		free(s->v[i]);
		s->v[i] = out;
	}
	return 0;
}

static int subst_all(struct boot_cmds *b, const char *run)
{
	if (subst_run(&b->prepare, run) || subst_run(&b->boot, run) || subst_run(&b->cfg, run) ||
	    subst_run(&b->host, run))
		return -ENOMEM;
	for (int i = 0; i < b->nshares; i++)
		if (subst_run(&b->shares[i], run))
			return -ENOMEM;
	return 0;
}

/* The guest's /cfg/run: mkdir cfg/ under the run directory and write the lines there, 0644. */
static int write_cfg(const char *run, const struct strs *cfg)
{
	char dir[160], path[176];
	int fd, rc = 0;

	if (snprintf(dir, sizeof dir, "%s/cfg", run) >= (int)sizeof dir)
		return -ENAMETOOLONG;
	if (mkdir(dir, 0755) < 0 && errno != EEXIST)
		return -errno;
	if (snprintf(path, sizeof path, "%s/run", dir) >= (int)sizeof path)
		return -ENAMETOOLONG;
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
	if (fd < 0)
		return -errno;
	for (int i = 0; i < cfg->n && !rc; i++) {
		size_t len = strlen(cfg->v[i]);

		if (write(fd, cfg->v[i], len) != (ssize_t)len || write(fd, "\n", 1) != 1)
			rc = errno ? -errno : -EIO;
	}
	if (close(fd) < 0 && !rc)
		rc = -errno;
	return rc;
}

/* Exec a helper of the supervisor. It dies with the supervisor, so a supervisor killed outright
 * leaves no VM or share daemon behind. The supervisor is single-threaded, so the signal is
 * tied to its life and not to one thread of it. */
static void sup_exec(char *const argv[], pid_t sup)
{
	if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != sup)
		_exit(127);
	execvp(argv[0], argv);
	if (errno == ENOENT && !strcmp(argv[0], "virtiofsd")) {	/* distributions keep it off PATH */
		static const char *const where[] = { "/usr/libexec/virtiofsd", "/usr/lib/qemu/virtiofsd" };

		for (size_t i = 0; i < sizeof where / sizeof *where; i++)
			execv(where[i], argv);
		errno = ENOENT;
	}
	fprintf(stderr, "juno: qemu backend: %s: %s\n", argv[0], strerror(errno));
	_exit(127);
}

/* Run a command of the dry run and wait for it: 0 when it exited 0. */
static int run_cmd(char *const argv[])
{
	pid_t pid;
	int status = 0;

	pid_t sup = getpid();

	fflush(NULL);
	pid = fork();
	if (pid < 0)
		return -1;
	if (!pid)
		sup_exec(argv, sup);
	if (waitpid(pid, &status, 0) < 0)
		return -1;
	return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

#define QEMU_SOCKET_WAIT_MS 5000	/* one virtiofsd socket */
#define QEMU_DEADLINE_GRACE_MS 2000	/* after the cell timeout, before the supervisor is killed */
#define QEMU_STOP_GRACE_MS 2000		/* SIGTERM, then SIGKILL, on a stop */

/* Wait for a share daemon's socket: 0 once it exists, -1 when the deadline or the five seconds
 * are up, -2 when the stop signal arrived instead. */
static int wait_socket(const char *path, uint64_t deadline)
{
	uint64_t gave_up = juno_now_ms() + QEMU_SOCKET_WAIT_MS;

	for (;;) {
		uint64_t now = juno_now_ms();
		struct stat st;

		if (stat(path, &st) == 0)
			return 0;
		if (sup_stop)
			return -2;
		if ((deadline && now >= deadline) || now >= gave_up)
			return -1;
		{
			struct timespec nap = { 0, 10 * 1000 * 1000 };

			nanosleep(&nap, NULL);
		}
	}
}

/* One console line: the exit marker is taken out of the stream, everything else is forwarded. */
static void emit_line(const char *line, bool *marker, int *marker_code)
{
	if (!strncmp(line, "JUNO-EXIT ", 10)) {
		*marker = true;
		*marker_code = atoi(line + 10);
		return;
	}
	fputs(line, stdout);
	fputc('\n', stdout);
}

/* The cell's stdio, as the ns backend sets it (copies first, so one fd may feed several), and
 * nothing else of the caller's: neither qemu nor its daemons inherit another descriptor. */
static void sup_stdio(const int stdio[3])
{
	{
		int fds[3];

		for (int i = 0; i < 3; i++)
			fds[i] = stdio[i] >= 0 ? fcntl(stdio[i], F_DUPFD_CLOEXEC, 3) : -1;
		for (int i = 0; i < 3; i++)
			if (fds[i] >= 0) {
				if (dup2(fds[i], i) < 0)
					_exit(125);
				close(fds[i]);
			} else if (stdio[i] >= 0) {
				_exit(125);
			}
	}
	if (syscall(SYS_close_range, 3U, ~0U, 0U) < 0) {
		long max = sysconf(_SC_OPEN_MAX);

		for (int fd = 3; fd < (max > 0 && max < 65536 ? max : 65536); fd++)
			close(fd);
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
}

static void sup_signals(void)
{
	struct sigaction sa = { .sa_handler = sup_stop_handler, .sa_flags = SA_RESTART };

	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);
}

/* The boot: prepare, the share daemons with their sockets, then qemu whose console comes out on
 * our stdout. Returns the code of the boot once qemu and the daemons are gone. */
static int run_boot(struct boot_cmds *b, uint64_t timeout_ms)
{
	uint64_t deadline = timeout_ms ? juno_now_ms() + timeout_ms : 0;
	pid_t *fsd = NULL;
	pid_t qpid = -1;
	int nfsd = 0;
	int qpipe[2] = { -1, -1 };
	int code = 125;		/* a boot that never reported its exit */
	pid_t self = getpid();

	if (b->prepare.n && run_cmd(b->prepare.v) != 0) {
		fprintf(stderr, "juno: qemu backend: the prepare command failed\n");
		goto out;
	}
	fsd = calloc((size_t)(b->nshares ? b->nshares : 1), sizeof *fsd);
	if (!fsd)
		goto out;
	for (int i = 0; i < b->nshares; i++) {
		char sock[512];
		pid_t pid;
		int rc;

		sock[0] = 0;
		for (int a = 0; a < b->shares[i].n; a++)
			if (!strncmp(b->shares[i].v[a], "--socket-path=", 14)) {
				snprintf(sock, sizeof sock, "%s", b->shares[i].v[a] + 14);
				break;
			}
		if (!sock[0]) {
			fprintf(stderr, "juno: qemu backend: a share command has no --socket-path\n");
			goto out;
		}
		fflush(NULL);
		pid = fork();
		if (pid < 0)
			goto out;
		if (!pid)
			sup_exec(b->shares[i].v, self);
		fsd[nfsd++] = pid;
		rc = wait_socket(sock, deadline);
		if (rc == -2) {			/* stopped before qemu ran */
			code = 143;
			goto out;
		}
		if (rc == -1) {			/* the deadline or a daemon that never appeared */
			code = deadline && juno_now_ms() >= deadline ? 137 : 125;
			goto out;
		}
	}

	if (pipe(qpipe) < 0)
		goto out;
	fflush(NULL);
	qpid = fork();
	if (qpid < 0)
		goto out;
	if (!qpid) {
		dup2(qpipe[1], 1);
		close(qpipe[0]);
		close(qpipe[1]);
		sup_exec(b->boot.v, self);
	}
	close(qpipe[1]);
	qpipe[1] = -1;

	/* qemu's console, line by line: JUNO-EXIT is taken as the code of the boot */
	{
		char buf[4096];
		size_t have = 0;
		bool marker = false, term_sent = false, killed = false;
		int marker_code = 0, qstatus = 0;
		uint64_t term_at = 0;

		for (;;) {
			struct pollfd waiting = { qpipe[0], POLLIN, 0 };
			uint64_t now = juno_now_ms();
			int wait_ms = -1, ready;

			if (sup_stop && !term_sent) {
				kill(qpid, SIGTERM);
				term_sent = true;
				term_at = now + QEMU_STOP_GRACE_MS;
			}
			if (term_sent && !killed && now >= term_at) {
				kill(qpid, SIGKILL);
				killed = true;
			}
			if (deadline && now >= deadline) {	/* the boot's own deadline wins the race */
				kill(qpid, SIGKILL);
				deadline = 0;
				killed = true;
			}
			if (killed)
				break;	/* the guest is dead: there is no console left to read (a
					 * helper that outlived it would hold the pipe open) */
			if (deadline) {
				uint64_t left = deadline - now;

				wait_ms = left > 1000000 ? 1000000 : (int)left;
			}
			if (term_sent && !killed) {
				int left = term_at > now ? (int)(term_at - now) : 0;

				if (wait_ms < 0 || left < wait_ms)
					wait_ms = left;
			}
			ready = poll(&waiting, 1, wait_ms);
			if (ready < 0) {
				if (errno == EINTR)
					continue;
				kill(qpid, SIGKILL);	/* the console is unreadable: never hang on it */
				break;
			}
			if (!ready)
				continue;		/* the deadline or the stop grace came due */
			ready = (int)read(qpipe[0], buf + have, sizeof buf - have - 1);
			if (!ready)
				break;			/* EOF: qemu is gone */
			if (ready < 0) {
				if (errno == EINTR)
					continue;
				kill(qpid, SIGKILL);
				break;
			}
			have += (size_t)ready;
			buf[have] = 0;
			{
				char *start = buf, *nl;

				while ((nl = strchr(start, '\n'))) {
					*nl = 0;
					emit_line(start, &marker, &marker_code);
					start = nl + 1;
				}
				have = strlen(start);
				if (have && have == sizeof buf - 1) {	/* one long line: pass it on */
					emit_line(buf, &marker, &marker_code);
					have = 0;
					start = buf;
				}
				memmove(buf, start, have + 1);		/* +1 keeps the NUL */
			}
		}
		if (have) {					/* a last line without its newline */
			buf[have] = 0;
			emit_line(buf, &marker, &marker_code);
		}
		if (waitpid(qpid, &qstatus, 0) < 0)
			qstatus = 0;
		if (marker)
			code = marker_code;
		else if (WIFSIGNALED(qstatus))
			code = 128 + WTERMSIG(qstatus);
		else if (sup_stop)
			code = 143;
		else
			code = 125;		/* a boot that ended without the guest saying so */
	}
out:
	for (int i = 0; i < nfsd; i++) {
		kill(fsd[i], SIGKILL);
		waitpid(fsd[i], NULL, 0);
	}
	free(fsd);
	if (qpipe[0] >= 0)
		close(qpipe[0]);
	if (qpipe[1] >= 0)
		close(qpipe[1]);
	return code;
}

/* The supervisor of a boot without a host cell. Never returns: it ends with _exit and the code
 * of the boot. */
static void supervisor_child(struct boot_cmds *b, const char *rundir, uint64_t timeout_ms,
			     const int stdio[3])
{
	int code;

	sup_stdio(stdio);
	sup_signals();
	code = run_boot(b, timeout_ms);
	rm_rundir(rundir);
	_exit(code);
}

/* --- exec into the running guest over the juno.exec port (src/qexec.h) --- */
#define QEMU_EXEC_READY_MS 30000	/* a guest that is still booting */

static int qx_write(int fd, const void *p, size_t n)
{
	const char *b = p;

	while (n) {
		ssize_t w = send(fd, b, n, MSG_NOSIGNAL);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return -1;
		b += w;
		n -= (size_t)w;
	}
	return 0;
}

static int qx_frame(int fd, int type, const void *p, uint32_t n)
{
	unsigned char h[QX_HDR];

	h[0] = (unsigned char)type;
	qx_put32(h + 1, n);
	if (qx_write(fd, h, sizeof h) < 0)
		return -1;
	return n ? qx_write(fd, p, n) : 0;
}

static int fd_write_all(int fd, const unsigned char *p, size_t n)
{
	while (n) {
		ssize_t w = write(fd, p, n);

		if (w < 0 && errno == EINTR)
			continue;
		if (w <= 0)
			return -1;
		p += w;
		n -= (size_t)w;
	}
	return 0;
}

/* One frame from the guest into buf (QX_HDR + QX_MAX bytes); -1 on a timeout or a hangup. */
static int qx_read(int fd, unsigned char *buf, size_t *have, int *type, uint32_t *n, uint64_t deadline)
{
	for (;;) {
		if (*have >= QX_HDR) {
			*n = qx_get32(buf + 1);
			if (*n > QX_MAX)
				return -1;
			if (*have >= QX_HDR + *n) {
				*type = buf[0];
				return 0;
			}
		}
		if (deadline) {
			struct pollfd pf = { fd, POLLIN, 0 };
			uint64_t now = juno_now_ms();
			int r;

			if (now >= deadline)
				return -1;
			r = poll(&pf, 1, (int)(deadline - now));
			if (r < 0 && errno == EINTR)
				continue;
			if (r <= 0)
				return -1;
		}
		ssize_t r = read(fd, buf + *have, QX_HDR + QX_MAX - *have);

		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return -1;
		*have += (size_t)r;
	}
}

static void qx_consume(unsigned char *buf, size_t *have, uint32_t n)
{
	memmove(buf, buf + QX_HDR + n, *have - QX_HDR - n);
	*have -= QX_HDR + n;
}

/* Runs in the supervisor's per-request helper, with the caller's stdio on fds 0..2. */
static int qemu_exec(juno_cell *cell, char *const argv[], int *status)
{
	struct sockaddr_un sa = { .sun_family = AF_UNIX };
	uint64_t deadline;
	unsigned char nonce[8], *buf = NULL, *args = NULL;
	char path[sizeof sa.sun_path + 16];
	size_t have = 0, alen = 0;
	int lock = -1, fd = -1, rc = -EIO, type = 0;
	bool in_open = true;
	uint32_t n;

	if (!cell->workdir || cell->done) {
		juno_seterr("qemu backend: the cell is not running");
		return -ESRCH;
	}
	for (char *const *a = argv; *a; a++)
		alen += strlen(*a) + 1;
	if (!alen || alen > QX_MAX) {
		juno_seterr("qemu backend: exec: bad argv");
		return -EINVAL;
	}
	snprintf(path, sizeof path, "%s/exec.lock", cell->workdir);
	lock = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (lock < 0 || flock(lock, LOCK_EX) < 0) {	/* one command at a time */
		rc = -errno;
		juno_seterr("qemu backend: exec lock: %s", strerror(errno));
		goto out;
	}
	deadline = juno_now_ms() + QEMU_EXEC_READY_MS;
	if ((size_t)snprintf(sa.sun_path, sizeof sa.sun_path, "%s/exec.sock", cell->workdir) >= sizeof sa.sun_path) {
		rc = -ENAMETOOLONG;
		juno_seterr("qemu backend: exec socket path too long");
		goto out;
	}
	buf = malloc(QX_HDR + QX_MAX);
	args = malloc(alen);
	if (!buf || !args) {
		rc = -ENOMEM;
		juno_seterr("qemu backend: out of memory");
		goto out;
	}
	alen = 0;
	for (char *const *a = argv; *a; a++) {
		size_t l = strlen(*a) + 1;

		memcpy(args + alen, *a, l);
		alen += l;
	}
	/* qemu listens once it runs; the guest answers once its init is up */
	for (;;) {
		fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
		if (fd < 0) {
			rc = -errno;
			goto out;
		}
		if (connect(fd, (struct sockaddr *)&sa, sizeof sa) == 0)
			break;
		close(fd);
		fd = -1;
		if (juno_now_ms() >= deadline) {
			rc = -ETIMEDOUT;
			juno_seterr("qemu backend: exec: the guest's exec port never opened");
			goto out;
		}
		usleep(20000);
	}
	if (getrandom(nonce, sizeof nonce, 0) != sizeof nonce)
		memset(nonce, 0x5a, sizeof nonce);
	/* the guest only reads once it is up: repeat the reset until it answers */
	for (uint64_t next = 0;;) {
		uint64_t now = juno_now_ms();

		if (now >= deadline) {
			rc = -ETIMEDOUT;
			juno_seterr("qemu backend: exec: the guest's exec agent did not answer");
			goto out;
		}
		if (now >= next) {
			if (qx_frame(fd, QX_RESET, nonce, sizeof nonce) < 0)
				goto hangup;
			next = now + 1000;
		}
		if (qx_read(fd, buf, &have, &type, &n, next < deadline ? next : deadline) < 0) {
			if (juno_now_ms() < next)
				goto hangup;
			continue;
		}
		if (type == QX_RESET_ACK && n == sizeof nonce && !memcmp(buf + QX_HDR, nonce, sizeof nonce)) {
			qx_consume(buf, &have, n);
			break;
		}
		qx_consume(buf, &have, n);	/* an earlier connection's leftovers */
	}
	if (qx_frame(fd, QX_EXEC, args, (uint32_t)alen) < 0)
		goto hangup;
	for (;;) {
		struct pollfd pf[3] = { { fd, POLLIN, 0 }, { in_open ? 0 : -1, POLLIN, 0 },
			{ juno_exec_caller_fd, POLLRDHUP, 0 } };

		if (have < QX_HDR || have < QX_HDR + qx_get32(buf + 1)) {
			if (poll(pf, 3, -1) < 0) {
				if (errno == EINTR)
					continue;
				goto hangup;
			}
			if (pf[2].revents & (POLLRDHUP | POLLHUP | POLLERR)) {
				/* the caller is gone: dropping the port makes the guest kill the command */
				rc = -ECANCELED;
				juno_seterr("qemu backend: exec: the caller hung up");
				goto out;
			}
			if (pf[1].revents) {
				unsigned char in[65536];
				ssize_t r = read(0, in, sizeof in);

				if (r < 0 && errno == EINTR)
					continue;
				if (r <= 0) {
					in_open = false;
					r = 0;
				}
				if (qx_frame(fd, QX_STDIN, in, (uint32_t)r) < 0)
					goto hangup;
			}
			if (!(pf[0].revents & (POLLIN | POLLHUP | POLLERR)))
				continue;
		}
		if (qx_read(fd, buf, &have, &type, &n, 0) < 0)
			goto hangup;
		if (type == QX_STDOUT || type == QX_STDERR)
			fd_write_all(type == QX_STDOUT ? 1 : 2, buf + QX_HDR, n);	/* a gone reader drops output */
		if (type == QX_EXIT && n == 4) {
			*status = (int)qx_get32(buf + QX_HDR);
			rc = 0;
			goto out;
		}
		qx_consume(buf, &have, n);
	}
hangup:
	rc = -EPIPE;
	juno_seterr("qemu backend: exec: the guest hung up");
out:
	if (fd >= 0)
		close(fd);
	if (lock >= 0)
		close(lock);
	free(buf);
	free(args);
	return rc;
}

/* ==================== the host cell (qemu.host-cell, default on) ====================
 * The supervisor stays on the host; qemu, its share daemons and qemu-img run in an ns cell started
 * from the "# host cell" section: the host root read-only, the run directory and the shares'
 * paths bound, /dev/kvm, Landlock and the seccomp list below. Inside, the hidden
 * `juno qemu-host RUNDIR TIMEOUT_MS` reads RUNDIR/cmds and runs the very same boot. */

/* What the allowlist profile lacks for qemu, virtiofsd and qemu-img; learned on a real boot. */
static const char host_seccomp[] =
	"# qemu, virtiofsd and qemu-img in the qemu host cell (seccomp = learn on a boot)\n"
	"preadv2\npwritev2\nsyncfs\n";

/* NAME as an absolute path: itself when it has a slash, the first match on PATH otherwise, and
 * the places distributions keep virtiofsd. */
static int resolve_exe(const char *name, char *out, size_t len)
{
	static const char *const fsd[] = { "/usr/libexec/virtiofsd", "/usr/lib/qemu/virtiofsd" };
	const char *path = getenv("PATH");

	if (strchr(name, '/')) {
		snprintf(out, len, "%s", name);
		return 0;
	}
	for (const char *p = path ? path : "/usr/bin:/bin"; *p; ) {
		const char *end = strchr(p, ':');
		size_t n = end ? (size_t)(end - p) : strlen(p);

		if (n && p[0] == '/' && (size_t)snprintf(out, len, "%.*s/%s", (int)n, p, name) < len &&
		    access(out, X_OK) == 0)
			return 0;
		p += n + (end ? 1 : 0);
	}
	if (!strcmp(name, "virtiofsd"))
		for (size_t i = 0; i < sizeof fsd / sizeof *fsd; i++)
			if (access(fsd[i], X_OK) == 0) {
				snprintf(out, len, "%s", fsd[i]);
				return 0;
			}
	juno_seterr("qemu backend: %s: not found on PATH", name);
	return -ENOENT;
}

/* The commands' first words as absolute paths: the host cell has no PATH of the caller's. */
static int resolve_cmd(struct strs *c)
{
	char path[4096], *copy;
	int rc;

	if (!c->n)
		return 0;
	if ((rc = resolve_exe(c->v[0], path, sizeof path)))
		return rc;
	/* the real file: it is bound into the cell, and a bind follows no symlink */
	if (!(copy = realpath(path, NULL)) && !(copy = strdup(path)))
		return -ENOMEM;
	free(c->v[0]);
	c->v[0] = copy;
	return 0;
}

static int put_section(FILE *f, const char *title, const struct strs *c)
{
	if (!c->n)
		return 0;
	fprintf(f, "%s\n", title);
	for (int i = 0; i < c->n; i++)
		fprintf(f, "%s\n", c->v[i]);
	return fputc('\n', f) == EOF ? -EIO : 0;
}

/* A file of the run directory, 0600, written whole. */
static int write_run_file(const char *run, const char *name, const char *text, size_t len)
{
	char path[256];
	int fd, rc = 0;

	if (snprintf(path, sizeof path, "%s/%s", run, name) >= (int)sizeof path)
		return -ENAMETOOLONG;
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (fd < 0)
		return -errno;
	if (fd_write_all(fd, (const unsigned char *)text, len) < 0)
		rc = -EIO;
	if (close(fd) < 0 && !rc)
		rc = -errno;
	return rc;
}

/* RUNDIR/cmds: the boot's sections with absolute commands, read by `juno qemu-host`. */
static int write_cmds(const char *run, const struct boot_cmds *b)
{
	char *buf = NULL;
	size_t size = 0;
	FILE *f = open_memstream(&buf, &size);
	int rc = 0;

	if (!f)
		return -errno;
	rc = put_section(f, "# prepare", &b->prepare);
	for (int i = 0; i < b->nshares && !rc; i++)
		rc = put_section(f, "# share -", &b->shares[i]);
	if (!rc)
		rc = put_section(f, "# boot", &b->boot);
	if (fclose(f) && !rc)
		rc = -errno;
	if (!rc)
		rc = write_run_file(run, "cmds", buf, size);
	free(buf);
	return rc;
}

struct hbind { const char *path; bool rw; };

static int hbind_cmp(const void *a, const void *b)
{
	size_t la = strlen(((const struct hbind *)a)->path), lb = strlen(((const struct hbind *)b)->path);

	return la < lb ? -1 : la > lb;
}

/* The ns spec of the host cell from the "# host cell" lines, @RUN@ already filled in. Binds go
 * shortest path first, so a path inside another bound one stays reachable. */
static int host_spec(const struct boot_cmds *b, const char *juno, bool kvm, juno_spec **out)
{
	juno_spec *h = juno_spec_new();
	struct hbind *binds;
	int nb = 0, rc = 0;
	char **argv;
	int na = 0;
	bool ll = ns_landlock_abi() > 0;
	const struct strs *cmds[3] = { &b->prepare, &b->boot, NULL };

	binds = calloc((size_t)b->host.n + (size_t)b->nshares + 4, sizeof *binds);
	argv = calloc((size_t)b->host.n + 1, sizeof *argv);
	if (!h || !binds || !argv) {
		rc = -ENOMEM;
		goto out;
	}
	/* the commands themselves: /usr is in the host-ro root already */
	for (int k = 0; k < 2 + b->nshares; k++) {
		const struct strs *c = k < 2 ? cmds[k] : &b->shares[k - 2];

		if (c->n && strncmp(c->v[0], "/usr/", 5))
			binds[nb++] = (struct hbind){ c->v[0], false };
	}
	for (int i = 0; i < b->host.n && !rc; i++) {
		const char *l = b->host.v[i], *v = strchr(l, '=');
		size_t kl;

		if (!v)
			continue;
		kl = (size_t)(v++ - l);
#define KEY(k) (kl == sizeof k - 1 && !strncmp(l, k, kl))
		if (KEY("root"))
			rc = juno_spec_set_root(h, JUNO_ROOT_HOST_RO, NULL);
		else if (KEY("juno"))
			rc = juno_spec_add_mount(h, JUNO_MOUNT_BIND, juno, v, JUNO_MNT_RO);
		else if (KEY("bind-ro") || KEY("bind-rw")) {
			if (KEY("bind-rw") || strncmp(v, "/usr/", 5))
				binds[nb++] = (struct hbind){ v, KEY("bind-rw") };
		} else if (KEY("dev")) {
			if (kvm) {
				rc = juno_spec_add_mount(h, JUNO_MOUNT_BIND, v, v, 0);
				if (!rc && ll)
					rc = juno_spec_add_landlock(h, v, JUNO_LL_READ | JUNO_LL_WRITE);
			}
		} else if (KEY("host-root"))
			rc = juno_spec_add_mount(h, JUNO_MOUNT_BIND, "/", v, JUNO_MNT_RO);
		else if (KEY("landlock-ro") || KEY("landlock-rw")) {
			if (ll)
				rc = juno_spec_add_landlock(h, v, JUNO_LL_READ | (KEY("landlock-rw") ? JUNO_LL_WRITE : 0));
		} else if (KEY("seccomp"))
			rc = juno_spec_set_option(h, "seccomp", v);
		else if (KEY("net"))
			rc = juno_spec_set_net(h, !strncmp(v, "nat", 3) ? JUNO_NET_NAT : JUNO_NET_NONE,
						strncmp(v, "nat:", 4) ? NULL : v + 4);
		else if (KEY("publish"))
			rc = juno_spec_add_publish(h, v);
		else if (KEY("argv"))
			argv[na++] = (char *)v;
#undef KEY
	}
	qsort(binds, (size_t)nb, sizeof *binds, hbind_cmp);
	for (int i = 0; i < nb && !rc; i++) {
		bool dup = false;
		char *real;

		for (int j = 0; j < i; j++)
			dup |= !strcmp(binds[j].path, binds[i].path);
		if (dup)
			continue;
		/* the real file: a bind follows no symlink, and /usr is there already */
		if (!(real = realpath(binds[i].path, NULL))) {
			juno_seterr("qemu backend: host cell: %s: %s", binds[i].path, strerror(errno));
			rc = -errno;
			break;
		}
		if (binds[i].rw || strncmp(real, "/usr/", 5))
			rc = juno_spec_add_mount(h, JUNO_MOUNT_BIND, real, binds[i].path,
						 binds[i].rw ? 0 : JUNO_MNT_RO);
		free(real);
	}
	if (!rc)
		rc = juno_spec_set_argv(h, argv);
	/* not root in the cell: virtiofsd as root wants capabilities the cell does not have */
	if (!rc)
		rc = juno_spec_set_user(h, getuid() >= 1 && getuid() <= 65535 ? (int)getuid() : 1000,
					getgid() >= 1 && getgid() <= 65535 ? (int)getgid() : 1000);
	if (!rc)
		rc = juno_spec_set_env(h, "PATH", "/usr/bin:/bin");
	if (!rc)
		rc = juno_spec_set_stdio(h, 0, 1, 2);
	if (rc && !juno_error()[0])
		juno_seterr("qemu backend: host cell: %s", strerror(-rc));
out:
	free(binds);
	free(argv);
	if (rc) {
		juno_spec_free(h);
		return rc;
	}
	*out = h;
	return 0;
}

/* Whether this qemu takes -sandbox: one built without seccomp refuses the option. */
static bool qemu_sandbox_ok(const char *qemu)
{
	pid_t pid;
	int status;

	fflush(NULL);
	pid = fork();
	if (pid < 0)
		return false;
	if (!pid) {
		int nul = open("/dev/null", O_RDWR | O_CLOEXEC);

		if (nul >= 0) {
			dup2(nul, 1);
			dup2(nul, 2);
		}
		execl(qemu, qemu, "-sandbox", QEMU_SANDBOX, "-machine", "help", (char *)NULL);
		_exit(127);
	}
	return waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status);
}

/* The host side of a hosted boot: resolve the commands, write cmds and the seccomp list, drop
 * -sandbox when qemu lacks it, and build the cell's spec. */
static int host_prepare(struct boot_cmds *b, const char *run, juno_spec **out)
{
	char juno[4096];
	int rc;

	if (juno_find_bin(juno, sizeof juno)) {
		juno_seterr("qemu backend: the juno binary was not found for the host cell (set JUNO_BIN, "
			    "or qemu.host-cell = off)");
		return -ENOENT;
	}
	if ((rc = resolve_cmd(&b->prepare)) || (rc = resolve_cmd(&b->boot)))
		return rc;
	for (int i = 0; i < b->nshares; i++)
		if ((rc = resolve_cmd(&b->shares[i])))
			return rc;
	if (!qemu_sandbox_ok(b->boot.v[0]))
		for (int i = 0; i + 1 < b->boot.n; i++)
			if (!strcmp(b->boot.v[i], "-sandbox")) {
				free(b->boot.v[i]);
				free(b->boot.v[i + 1]);
				memmove(&b->boot.v[i], &b->boot.v[i + 2], (size_t)(b->boot.n - i - 1) * sizeof *b->boot.v);
				b->boot.n -= 2;
				break;
			}
	if ((rc = write_cmds(run, b)) ||
	    (rc = write_run_file(run, "seccomp", host_seccomp, sizeof host_seccomp - 1))) {
		juno_seterr("qemu backend: %s: %s", run, strerror(-rc));
		return rc;
	}
	return host_spec(b, juno, access("/dev/kvm", R_OK | W_OK) == 0, out);
}

#define HOST_LIFELINE_FD 3	/* in the host cell: EOF once the supervisor is gone */

/* The supervisor of a hosted boot: start the host cell, pass a stop on, wait for its code. The
 * cell outlives a supervisor killed outright, so it gets the read end of a pipe whose only
 * writer is this process: its EOF stops the boot. */
static void hosted_child(juno_spec *h, const char *rundir, const int stdio[3])
{
	juno_cell *cell = NULL;
	int code = 125, rc;
	bool term = false;
	uint64_t kill_at = 0;
	int life[2];

	sup_stdio(stdio);
	sup_signals();
	if (pipe2(life, O_CLOEXEC) < 0 || juno_spec_pass_fd(h, life[0], HOST_LIFELINE_FD)) {
		fprintf(stderr, "juno: qemu backend: host cell: lifeline: %s\n", strerror(errno));
		goto out;
	}
	rc = juno_start(h, &cell);
	close(life[0]);
	if (rc) {
		fprintf(stderr, "juno: qemu backend: host cell: %s\n", juno_error()[0] ? juno_error() : strerror(-rc));
		goto out;
	}
	for (;;) {
		struct pollfd p = { juno_cell_fd(cell), POLLIN, 0 };
		int status;
		uint64_t now;

		rc = juno_cell_wait(cell, &status, 0);
		if (!rc) {
			code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
			break;
		}
		if (rc != -ETIMEDOUT)
			break;
		now = juno_now_ms();
		if (sup_stop && !term) {
			juno_cell_kill(cell, SIGTERM);
			term = true;
			kill_at = now + QEMU_STOP_GRACE_MS + 1000;
		}
		if (kill_at && now >= kill_at) {
			juno_cell_kill(cell, SIGKILL);
			kill_at = 0;
		}
		poll(&p, 1, kill_at ? 100 : sup_stop && !term ? 0 : 1000);
	}
	juno_cell_free(cell);
out:
	rm_rundir(rundir);
	_exit(code);
}

int juno_qemu_host(const char *rundir, const char *timeout_ms)
{
	char path[256], *text;
	struct boot_cmds b;
	uint64_t tmo;
	size_t len;
	int fd, rc;

	if (juno_parse_number(timeout_ms, &tmo) ||
	    snprintf(path, sizeof path, "%s/cmds", rundir) >= (int)sizeof path) {
		fprintf(stderr, "juno: qemu-host: bad arguments\n");
		return 125;
	}
	if ((fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)) < 0) {
		fprintf(stderr, "juno: qemu-host: %s: %s\n", path, strerror(errno));
		return 125;
	}
	text = malloc(65536);
	len = 0;
	while (text && len < 65535) {
		ssize_t n = read(fd, text + len, 65535 - len);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break;
		len += (size_t)n;
	}
	close(fd);
	if (text)
		text[len] = 0;
	rc = !text || len == 65535;
	if (rc || parse_sections(text, &b)) {
		free(text);
		fprintf(stderr, "juno: qemu-host: %s: unreadable\n", path);
		return 125;
	}
	free(text);
	setvbuf(stdout, NULL, _IOLBF, 0);
	sup_signals();
	/* the supervisor's lifeline: its EOF raises SIGIO, which stops the boot like SIGTERM */
	if (fcntl(HOST_LIFELINE_FD, F_SETFD, FD_CLOEXEC) == 0) {
		struct sigaction sa = { .sa_handler = sup_stop_handler, .sa_flags = SA_RESTART };
		struct pollfd p = { HOST_LIFELINE_FD, POLLIN, 0 };

		sigaction(SIGIO, &sa, NULL);
		if (fcntl(HOST_LIFELINE_FD, F_SETOWN, getpid()) < 0 ||
		    fcntl(HOST_LIFELINE_FD, F_SETFL, O_ASYNC | O_NONBLOCK) < 0 || poll(&p, 1, 0) != 0)
			sup_stop = 1;	/* no way to notice, or the supervisor is gone already */
	}
	rc = run_boot(&b, tmo);
	free_sections(&b);
	return rc;
}

/* The cell is alive: the supervisor is the cell's process and qemu is its child. */
static int qemu_start(const juno_spec *s, juno_cell *c)
{
	const char *guard = getenv("JUNO_QEMU_BOOT");
	struct boot_cmds b;
	char rundir[128] = "";
	char *text = NULL;
	juno_spec *host = NULL;
	bool hosted = host_cell_on(s);
	pid_t pid;
	int pidfd, rc;

	c->tmofd = c->ttyfd = -1;	/* only from here on may release() run */
	if (!guard || strcmp(guard, "1")) {
		juno_seterr("qemu backend: booting is experimental; set JUNO_QEMU_BOOT=1");
		return -ENOTSUP;
	}
	if ((rc = make_rundir(rundir, sizeof rundir)))
		return rc;
	if (!(c->workdir = strdup(rundir))) {
		rc = -ENOMEM;
		juno_seterr("qemu backend: out of memory");
		goto fail;
	}
	if ((rc = qemu_commands(s, &text, hosted))) {
		if (rc == -ENOMEM)
			juno_seterr("qemu backend: out of memory");
		goto fail;
	}
	rc = parse_sections(text, &b);
	free(text);
	text = NULL;
	if (rc)
		goto fail;
	if ((rc = subst_all(&b, rundir))) {
		juno_seterr("qemu backend: out of memory");
		goto fail_sections;
	}
	if ((rc = write_cfg(rundir, &b.cfg))) {
		juno_seterr("qemu backend: %s/cfg/run: %s", rundir, strerror(-rc));
		goto fail_sections;
	}
	if (hosted && (rc = host_prepare(&b, rundir, &host)))
		goto fail_sections;
	fflush(NULL);
	pid = fork();
	if (pid < 0) {
		rc = -errno;
		juno_seterr("qemu backend: supervisor: %s", strerror(-rc));
		goto fail_sections;
	}
	if (!pid && host)
		hosted_child(host, rundir, s->stdio);
	if (!pid)
		supervisor_child(&b, rundir,
				 s->limit_set[JUNO_LIMIT_TIMEOUT_MS] ? s->limit[JUNO_LIMIT_TIMEOUT_MS] : 0,
				 s->stdio);
	pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
	if (pidfd < 0 && errno != ENOSYS) {
		rc = -errno;
		juno_seterr("qemu backend: supervisor: %s", strerror(-rc));
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		goto fail_sections;
	}
	/* No pidfd on this host (a kernel older than 5.3, or a cell whose seccomp profile does not
	 * allow it): the supervisor is our own child, so kill(2) and waitpid(2) do the same job. */
	if (pidfd < 0)
		pidfd = -1;
	c->pid = pid;
	c->pidfd = pidfd;
	c->ipidfd = pidfd;
	/* The supervisor enforces the cell's timeout itself and exits 137 for it, so the deadline
	 * seen here is the timeout plus a grace: only a supervisor that hangs instead of enforcing
	 * is killed at it, which is the case that sets timed_out, where the ns code does. */
	if (s->limit_set[JUNO_LIMIT_TIMEOUT_MS])
		c->deadline_ms = juno_now_ms() + s->limit[JUNO_LIMIT_TIMEOUT_MS] + QEMU_DEADLINE_GRACE_MS;
	free_sections(&b);
	juno_spec_free(host);
	return 0;

fail_sections:
	free_sections(&b);
	juno_spec_free(host);
fail:
	rm_rundir(rundir);
	free(c->workdir);
	c->workdir = NULL;
	return rc;
}

static int qemu_kill(juno_cell *cell, int sig)
{
	if (cell->done)
		return -ESRCH;
	if (cell->pidfd >= 0) {
		if (syscall(SYS_pidfd_send_signal, cell->pidfd, sig, NULL, 0) < 0)
			return -errno;
		return 0;
	}
	if (kill(cell->pid, sig) < 0)	/* no pidfd: the supervisor is our own child */
		return -errno;
	return 0;
}

/* Collect the exit status if the supervisor has exited: 1 reaped, 0 still running, <0 error.
 * No tmofd here: the guest has no fd to report a timeout with, the host enforces it. */
static int qemu_reap(juno_cell *cell)
{
	siginfo_t info;

	if (cell->pidfd < 0) {
		pid_t got = waitpid(cell->pid, &cell->status, WNOHANG);

		if (got < 0)
			return -errno;
		if (!got)
			return 0;
		cell->done = true;
		return 1;
	}

	memset(&info, 0, sizeof info);
	if (waitid(P_PIDFD, cell->pidfd, &info, WEXITED | WNOHANG) < 0)
		return -errno;
	if (info.si_pid == 0)
		return 0;

	switch (info.si_code) {
	case CLD_EXITED:
		cell->status = (info.si_status & 0xff) << 8;
		break;
	case CLD_DUMPED:
		cell->status = (info.si_status & 0x7f) | 0x80;
		break;
	default:
		cell->status = info.si_status & 0x7f;
		break;
	}
	cell->done = true;
	return 1;
}

static int qemu_wait(juno_cell *cell, int *status, int timeout_ms)
{
	uint64_t caller_deadline = timeout_ms < 0 ? 0 : juno_now_ms() + timeout_ms;

	while (!cell->done) {
		uint64_t now = juno_now_ms();
		uint64_t next_deadline = 0;
		int wait_ms = -1;
		int ready;

		if (cell->deadline_ms && !cell->timed_out)
			next_deadline = cell->deadline_ms;
		if (caller_deadline && (!next_deadline || caller_deadline < next_deadline))
			next_deadline = caller_deadline;
		if (next_deadline)
			wait_ms = next_deadline > now ? (int)(next_deadline - now) : 0;

		if (cell->pidfd >= 0) {
			struct pollfd waiting = { cell->pidfd, POLLIN, 0 };

			ready = poll(&waiting, 1, wait_ms);
			if (ready < 0 && errno != EINTR)
				return -errno;
			if (ready > 0) {
				ready = qemu_reap(cell);
				if (ready < 0)
					return ready;
				continue;
			}
		} else {
/* no pidfd: nap, then look at the child; the nap is bounded so a deadline is still met */
			int nap = wait_ms < 0 || wait_ms > 200 ? 200 : wait_ms;

			if (poll(NULL, 0, nap) < 0 && errno != EINTR)
				return -errno;
			ready = qemu_reap(cell);
			if (ready < 0)
				return ready;
			if (ready > 0)
				continue;
		}

		now = juno_now_ms();
		if (cell->deadline_ms && !cell->timed_out && now >= cell->deadline_ms) {
			cell->timed_out = true;
			caller_deadline = 0;
			qemu_kill(cell, SIGKILL);
		} else if (caller_deadline && now >= caller_deadline && !cell->timed_out) {
			return -ETIMEDOUT;
		}
	}
	if (status)
		*status = cell->status;
	return 0;
}

static void qemu_release(juno_cell *cell)
{
	if (!cell->done && cell->pid > 0) {	/* pid > 0 only after a supervisor was started */
		/* SIGTERM lets the supervisor stop qemu and its daemons; SIGKILL if it does not */
		qemu_kill(cell, SIGTERM);
		if (qemu_wait(cell, NULL, QEMU_STOP_GRACE_MS + 1000) == -ETIMEDOUT) {
			qemu_kill(cell, SIGKILL);
			qemu_wait(cell, NULL, -1);
		}
	}
	if (cell->pidfd >= 0)
		close(cell->pidfd);
	if (cell->ipidfd >= 0 && cell->ipidfd != cell->pidfd)
		close(cell->ipidfd);
	if (cell->tmofd >= 0)
		close(cell->tmofd);
	if (cell->ttyfd >= 0)
		close(cell->ttyfd);
	if (cell->workdir) {
		rm_rundir(cell->workdir);
		free(cell->workdir);
		cell->workdir = NULL;
	}
}

#else /* _WIN32: the Windows host's launcher is src/win/qemu_win.c */
static int qemu_start(const juno_spec *s, juno_cell *c)
{
	(void)s;
	(void)c;
	juno_seterr("qemu backend: booting is not implemented on this host; use --dry-run");
	return -ENOTSUP;
}

static int qemu_kill(juno_cell *c, int sig)
{
	(void)c;
	(void)sig;
	return -ENOTSUP;
}

static int qemu_wait(juno_cell *c, int *status, int timeout_ms)
{
	(void)c;
	(void)status;
	(void)timeout_ms;
	return -ENOTSUP;
}

static void qemu_release(juno_cell *c)
{
	(void)c;
}
#endif

const struct juno_backend juno_qemu_backend = {
	.name = "qemu",
	.probe = qemu_probe,
	.start = qemu_start,
	.kill = qemu_kill,
	.wait = qemu_wait,
#ifndef _WIN32
	.exec = qemu_exec,
#endif
	.release = qemu_release,
	.validate = qemu_validate,
	.dry_run = qemu_dry_run,
};
