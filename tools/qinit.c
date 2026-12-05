/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* The guest init: the static /init of the initrd. It mounts the base filesystems, reads the
 * config from the cfg share, sets the guest up from it and execs the command; as PID 1 it
 * reaps every child and leaves with the payload's status.
 * usage: qinit [--check FILE]  check parses with the same parser and prints the plan only:
 * nothing is mounted, nothing chroots, nothing reboots. */
#include <dirent.h>
#include <grp.h>
#include <sched.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../src/qexec.h"

#define ERRLEN 256
#define MAX_MNT 64
#define MAX_TMP 64
#define MAX_ENV 64
#define MAX_ARG 64
#define MAX_LAYER 64
#define MODDIR "/lib/modules/"
#define MAX_DISK 26
#define VALLEN 512
#define P9DATA "trans=virtio,msize=262144"
/* qemu user-mode networking (slirp): the guest's fixed IPv4 address, gateway and DNS; 10.0.3.0/24
 * (not slirp's 10.0.2.0/24 default) keeps it apart from the host cell's own 10.0.2.x */
#define NAT_ADDR "10.0.3.15"
#define NAT_MASK "255.255.255.0"
#define NAT_GW "10.0.3.2"
#define NAT_DNS "10.0.3.3"
#define PATH_DEF "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

struct mnt { char tag[64]; char dst[256]; int ro; };

struct cfg {
	int root_blk, root_ro, root_layers, layer_blk, pids_set, nmnt, ntmp, nenv, nargs;	/* root defaults to ro */
	unsigned long pids;
	unsigned long uid, gid;		/* the payload's user, from uid=/gid= */
	int uid_set, gid_set;
	char root_dev[128], share[16], hostname[256], cwd[256], net[8], tty[8], inner[8];
	struct mnt mnts[MAX_MNT];
	char tmps[MAX_TMP][256], envs[MAX_ENV][VALLEN], args[MAX_ARG][VALLEN];
	char *argv[MAX_ARG + 1];
};

static struct cfg C = { .root_ro = 1 };

/* the parser: --check and the run share every line of it */
static int errf(char *err, size_t n, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static int errf(char *err, size_t n, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(err, n, fmt, ap);
	va_end(ap);
	return -1;
}

/* up to nf fields on sep; 0 when there are more than nf */
static int split(char *s, char sep, char *f[], int nf)
{
	int n = 1;

	f[0] = s;
	for (char *p = s; *p; p++) {
		if (*p != sep) continue;
		if (n >= nf) return 0;
		*p = 0;
		f[n++] = p + 1;
	}
	return n;
}

static int parse_mode(const char *s, int *ro, char *err, size_t n)
{
	if (!strcmp(s, "ro")) { *ro = 1; return 0; }
	if (!strcmp(s, "rw")) { *ro = 0; return 0; }
	return errf(err, n, "mode must be ro or rw, got '%s'", s);
}

/* a key whose value is one of two words */
static int want(const char *val, const char *a, const char *b, char *dst, size_t dstlen,
		const char *key, char *err, size_t n)
{
	if (strcmp(val, a) && strcmp(val, b)) return errf(err, n, "%s must be %s or %s, got '%s'", key, a, b, val);
	snprintf(dst, dstlen, "%s", val);
	return 0;
}

static int parse_root(struct cfg *c, char *val, char *err, size_t n)
{
	char *f[3];
	int nf = split(val, ':', f, 3);
	int ro;

	if ((nf == 2 || nf == 3) && !strcmp(f[0], "overlay")) {
		char *end;
		long v = strtol(f[1], &end, 10);
		int blk = nf == 3;

		if (blk && strcmp(f[2], "blk")) return errf(err, n, "overlay layers must be shares or blk, got '%s'", f[2]);
		if (!f[1][0] || *end || v < 1 || v > (blk ? MAX_DISK : MAX_LAYER))
			return errf(err, n, "overlay layer count must be 1..%d, got '%s'", blk ? MAX_DISK : MAX_LAYER, f[1]);
		c->root_blk = 0; c->root_ro = 0; c->root_layers = (int)v; c->layer_blk = blk;
		return 0;
	}
	if (nf == 2 && !strcmp(f[0], "root")) {
		if (parse_mode(f[1], &ro, err, n) < 0) return -1;
		c->root_blk = 0; c->root_ro = ro; c->root_layers = 0;
		return 0;
	}
	if (nf == 3 && !strcmp(f[0], "blk")) {
		if (f[1][0] != '/') return errf(err, n, "root device must be a path, got '%s'", f[1]);
		if (parse_mode(f[2], &ro, err, n) < 0) return -1;
		c->root_blk = 1; c->root_ro = ro; c->root_layers = 0;
		snprintf(c->root_dev, sizeof c->root_dev, "%s", f[1]);
		return 0;
	}
	return errf(err, n, "root must be TAG:ro|rw, blk:DEVICE:ro|rw or overlay:N[:blk]");
}

static int parse_mount(struct cfg *c, char *val, char *err, size_t n)
{
	char *f[3];
	struct mnt *m;
	int ro;

	if (split(val, ':', f, 3) != 3) return errf(err, n, "mount must be TAG:DST:ro|rw");
	if (!f[0][0]) return errf(err, n, "mount tag is empty");
	if (f[1][0] != '/') return errf(err, n, "mount destination must be an absolute path, got '%s'", f[1]);
	if (parse_mode(f[2], &ro, err, n) < 0) return -1;
	if (c->nmnt >= MAX_MNT) return errf(err, n, "too many mount lines");
	m = &c->mnts[c->nmnt++];
	snprintf(m->tag, sizeof m->tag, "%s", f[0]);
	snprintf(m->dst, sizeof m->dst, "%s", f[1]);
	m->ro = ro;
	return 0;
}

static int parse_line(struct cfg *c, char *line, char *err, size_t n)
{
	char *eq, *key, *val;

	if (!line[0] || line[0] == '#') return 0;
	eq = strchr(line, '=');
	if (!eq) return errf(err, n, "missing '='");
	*eq = 0;
	key = line; val = eq + 1;
	if (!strcmp(key, "share")) return want(val, "virtiofs", "9p", c->share, sizeof c->share, key, err, n);
	if (!strcmp(key, "root")) return parse_root(c, val, err, n);
	if (!strcmp(key, "net")) return want(val, "nat", "none", c->net, sizeof c->net, key, err, n);
	if (!strcmp(key, "inner")) return want(val, "ns", "off", c->inner, sizeof c->inner, key, err, n);
	if (!strcmp(key, "tty")) return want(val, "yes", "no", c->tty, sizeof c->tty, key, err, n);
	if (!strcmp(key, "hostname") || !strcmp(key, "cwd")) {
		int is_cwd = key[0] == 'c';
		char *dst = is_cwd ? c->cwd : c->hostname;
		size_t dlen = is_cwd ? sizeof c->cwd : sizeof c->hostname;

		if (!val[0] || (is_cwd && val[0] != '/'))
			return errf(err, n, "%s must be %s", key, is_cwd ? "an absolute path" : "non-empty");
		snprintf(dst, dlen, "%s", val);
		return 0;
	}
	if (!strcmp(key, "pids")) {
		char *end;
		unsigned long v = strtoul(val, &end, 10);

		if (!val[0] || *end || !v) return errf(err, n, "pids must be a positive number, got '%s'", val);
		c->pids = v; c->pids_set = 1;
		return 0;
	}
	if (!strcmp(key, "uid") || !strcmp(key, "gid")) {
		char *end;
		unsigned long v = strtoul(val, &end, 10);
		int is_uid = key[0] == 'u';

		if (!val[0] || *end || val[0] == '-' || v > 0xffffffffUL)
			return errf(err, n, "%s must be a non-negative number, got '%s'", key, val);
		if (is_uid) { c->uid = v; c->uid_set = 1; }
		else { c->gid = v; c->gid_set = 1; }
		return 0;
	}
	if (!strcmp(key, "mount")) return parse_mount(c, val, err, n);
	if (!strcmp(key, "tmpfs")) {
		if (val[0] != '/') return errf(err, n, "tmpfs destination must be an absolute path, got '%s'", val);
		if (c->ntmp >= MAX_TMP) return errf(err, n, "too many tmpfs lines");
		snprintf(c->tmps[c->ntmp++], sizeof c->tmps[0], "%s", val);
		return 0;
	}
	if (!strcmp(key, "env")) {
		if (!strchr(val, '=') || val[0] == '=') return errf(err, n, "env must be KEY=VALUE");
		if (c->nenv >= MAX_ENV) return errf(err, n, "too many env lines");
		snprintf(c->envs[c->nenv++], sizeof c->envs[0], "%s", val);
		return 0;
	}
	if (!strcmp(key, "argv")) {
		if (!val[0]) return errf(err, n, "empty argv");
		if (c->nargs >= MAX_ARG) return errf(err, n, "too many argv lines");
		snprintf(c->args[c->nargs], sizeof c->args[0], "%s", val);
		c->argv[c->nargs] = c->args[c->nargs];
		c->nargs++;
		return 0;
	}
	return errf(err, n, "unknown key '%s'", key);
}

/* the whole file; ERR gets "line N: MESSAGE" for every failure */
static int parse_file(struct cfg *c, FILE *f, char *err, size_t n)
{
	char *line = NULL, one[200];
	size_t cap = 0;
	ssize_t len;
	int lines = 0;

	while ((len = getline(&line, &cap, f)) >= 0) {
		lines++;
		if (len > 0 && line[len - 1] == '\n') line[len - 1] = 0;
		if (parse_line(c, line, one, sizeof one) < 0) {
			snprintf(err, n, "line %d: %s", lines, one);
			free(line);
			return -1;
		}
	}
	free(line);
	if (ferror(f)) return errf(err, n, "line %d: read error", lines + 1);
	if (!c->nargs) return errf(err, n, "line %d: missing argv", lines + 1);
	return 0;
}

static void notice(const struct cfg *c)
{
	if (c->pids_set) fprintf(stderr, "qinit: pids=%lu not enforced yet\n", c->pids);
}

/* the plan of --check: one line per step, in the order the run performs them */
static void print_plan(const struct cfg *c)
{
	if (c->root_blk) printf("root blk %s %s\n", c->root_dev, c->root_ro ? "ro" : "rw");
	else if (c->root_layers) {
		fputs("root overlay", stdout);
		for (int i = 0; i < c->root_layers; i++)
			if (c->layer_blk) printf("%s/dev/vd%c", i ? ":" : " ", 'a' + i);
			else printf("%sl%d", i ? ":" : " ", i);
		if (c->layer_blk) fputs(" squashfs", stdout);
		puts(" upper tmpfs");
	} else printf("root root %s\n", c->root_ro ? "ro" : "rw");
	for (int i = 0; i < c->ntmp; i++) printf("tmpfs %s\n", c->tmps[i]);
	for (int i = 0; i < c->nmnt; i++)
		printf("mount %s %s %s\n", c->mnts[i].tag, c->mnts[i].dst, c->mnts[i].ro ? "ro" : "rw");
	if (c->hostname[0]) printf("hostname %s\n", c->hostname);
	if (c->cwd[0]) printf("cwd %s\n", c->cwd);
	if (!strcmp(c->net, "nat")) printf("net nat " NAT_ADDR "/24 gw " NAT_GW " dns " NAT_DNS "\n");
	else if (c->net[0]) printf("net %s\n", c->net);
	for (int i = 0; i < c->nenv; i++) printf("env %s\n", c->envs[i]);
	if (!strcmp(c->inner, "ns")) puts("inner ns user mount pid ipc uts");
	if (c->uid_set || c->gid_set) printf("user %lu:%lu\n", c->uid, c->gid);
	fputs("exec", stdout);
	for (int i = 0; i < c->nargs; i++) printf(" %s", c->argv[i]);
	putchar('\n');
}

/* the run */
static void finish(int n)
{
	printf("\nJUNO-EXIT %d\n", n);
	fflush(stdout);
	sync();
	reboot(RB_POWER_OFF);
	_exit(n);
}

static void fail(const char *msg)
{
	fprintf(stderr, "qinit: %s\n", msg);
	fflush(stderr);
	finish(125);
}

static void fail_errno(const char *what)
{
	char buf[512];

	snprintf(buf, sizeof buf, "%s: %s", what, strerror(errno));
	fail(buf);
}

/* mkdir -p */
static int mkdir_p(const char *path)
{
	char buf[512];

	snprintf(buf, sizeof buf, "%s", path);
	for (char *p = buf + 1; *p; p++) {
		if (*p != '/') continue;
		*p = 0;
		if (mkdir(buf, 0755) < 0 && errno != EEXIST) return -1;
		*p = '/';
	}
	if (mkdir(buf, 0755) < 0 && errno != EEXIST) return -1;
	return 0;
}

/* a config destination inside the new root, created first */
static const char *newroot(char *dst, size_t n, const char *p)
{
	snprintf(dst, n, "/newroot%s", p);
	if (mkdir_p(dst) < 0) fail_errno(dst);
	return dst;
}

static void mount_tag(const char *tag, const char *dst, int ro, const struct cfg *c)
{
	const char *fs = strcmp(c->share, "9p") ? "virtiofs" : "9p";
	const char *data = fs[0] == '9' ? P9DATA : NULL;

	if (mount(tag, dst, fs, ro ? MS_RDONLY : 0, data) < 0) fail_errno(tag);
}

/* the cfg share carries the config, so its fstype cannot be read from it: try both */
static void mount_cfg(void)
{
	if (mount("cfg", "/cfg", "virtiofs", MS_RDONLY, NULL) == 0) return;
	if (mount("cfg", "/cfg", "9p", MS_RDONLY, P9DATA) == 0) return;
	fail_errno("mount cfg on /cfg");
}

static void move_into(const char *src)
{
	char dst[256];

	snprintf(dst, sizeof dst, "/newroot%s", src);
	if (mkdir_p(dst) < 0) fail_errno(dst);
	if (mount(src, dst, NULL, MS_MOVE, NULL) < 0) fail_errno(src);
}

/* fs (a /proc/filesystems name) or the driver dir drv, else MODDIR NAME.ko from the initrd:
 * modules in the stock guest kernel */
static void load_module(const char *why, const char *name, const char *fs, const char *drv, int optional)
{
	char line[128], ko[64], msg[256];
	FILE *f;
	int fd, have = 0;

	if (fs && (f = fopen("/proc/filesystems", "r"))) {
		snprintf(ko, sizeof ko, "\t%s\n", fs);
		while (fgets(line, sizeof line, f))
			if (strstr(line, ko)) have = 1;
		fclose(f);
	}
	if (have || (drv && !access(drv, F_OK))) return;
	snprintf(ko, sizeof ko, MODDIR "%s.ko", name);
	if ((fd = open(ko, O_RDONLY | O_CLOEXEC)) < 0) {
		if (errno == ENOENT && optional) return;
		if (errno == ENOENT) {
			snprintf(msg, sizeof msg, "%s: the kernel has no %s and the initrd has no %s"
				 " (rebuild it: make initrd JUNO_QEMU_MODULES=/lib/modules/VERSION)", why, name, ko);
			fail(msg);
		}
		fail_errno(ko);
	}
	if (syscall(SYS_finit_module, fd, "", 0) < 0 && errno != EEXIST) fail_errno(ko);
	close(fd);
}

/* the layers read-only, a tmpfs upper, the overlay on /newroot */
static void mount_overlay(const struct cfg *c)
{
	char tag[16], dir[64], *opts;
	size_t len = 128 + (size_t)c->root_layers * 24, used;

	load_module("root=overlay", "overlay", "overlay", NULL, 0);
	if (c->layer_blk) {
		load_module("root=overlay", "virtio_blk", NULL, "/sys/bus/virtio/drivers/virtio_blk", 0);
		load_module("root=overlay", "squashfs", "squashfs", NULL, 0);
	}
	if (!(opts = malloc(len))) fail("out of memory");
	used = (size_t)snprintf(opts, len, "userxattr,upperdir=/ovl/upper,workdir=/ovl/work,lowerdir=");
	for (int i = 0; i < c->root_layers; i++) {
		snprintf(tag, sizeof tag, "l%d", i);
		snprintf(dir, sizeof dir, "/layers/l%d", i);
		if (mkdir_p(dir) < 0) fail_errno(dir);
		if (c->layer_blk) {
			char dev[16];

			snprintf(dev, sizeof dev, "/dev/vd%c", 'a' + i);
			if (mount(dev, dir, "squashfs", MS_RDONLY, NULL) < 0) fail_errno(dev);
		} else mount_tag(tag, dir, 1, c);
		used += (size_t)snprintf(opts + used, len - used, "%s%s", i ? ":" : "", dir);
	}
	if (mkdir_p("/ovl") < 0) fail_errno("mkdir /ovl");
	if (mount("tmpfs", "/ovl", "tmpfs", 0, "mode=0755") < 0) fail_errno("mount tmpfs on /ovl");
	if (mkdir_p("/ovl/upper") < 0 || mkdir_p("/ovl/work") < 0) fail_errno("mkdir /ovl/upper");
	if (mount("overlay", "/newroot", "overlay", 0, opts) < 0) fail_errno("mount overlay on /newroot");
	free(opts);
}

static void loopback_up(void)
{
	struct ifreq ifr;
	int fd = socket(AF_INET, SOCK_DGRAM, 0);

	if (fd < 0) fail_errno("socket");
	memset(&ifr, 0, sizeof ifr);
	memcpy(ifr.ifr_name, "lo", 3);
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) fail_errno("lo SIOCGIFFLAGS");
	ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
	if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) fail_errno("lo SIOCSIFFLAGS");
	close(fd);
}

/* net=nat: virtio_net (and the failover modules it needs) from the initrd unless built in */
static void nat_modules(void)
{
	if (!access("/sys/bus/virtio/drivers/virtio_net", F_OK)) return;
	load_module("net=nat", "failover", NULL, "/sys/module/failover", 1);
	load_module("net=nat", "net_failover", NULL, "/sys/module/net_failover", 1);
	load_module("net=nat", "virtio_net", NULL, "/sys/bus/virtio/drivers/virtio_net", 0);
}

/* the first interface other than lo; the NIC may show up a moment after the driver loads */
static void nat_ifname(char *name, size_t n)
{
	for (int tries = 0; tries < 200; tries++) {
		DIR *d = opendir("/sys/class/net");
		struct dirent *e;

		name[0] = 0;
		while (d && (e = readdir(d)))
			if (e->d_name[0] != '.' && strcmp(e->d_name, "lo") && strlen(e->d_name) < n) {
				snprintf(name, n, "%s", e->d_name);
				break;
			}
		if (d) closedir(d);
		if (name[0]) return;
		usleep(10000);
	}
	fail("net=nat: no network interface appeared (is virtio-net on the qemu line?)");
}

static void set_sin(struct sockaddr *sa, const char *ip)
{
	struct sockaddr_in *sin = (struct sockaddr_in *)sa;

	memset(sin, 0, sizeof *sin);
	sin->sin_family = AF_INET;
	inet_pton(AF_INET, ip, &sin->sin_addr);
}

/* the link up with the fixed address, the default route through the gateway */
static void nat_up(void)
{
	struct ifreq ifr;
	struct rtentry rt;
	char name[IFNAMSIZ];
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (fd < 0) fail_errno("socket");
	nat_ifname(name, sizeof name);
	memset(&ifr, 0, sizeof ifr);
	memcpy(ifr.ifr_name, name, strlen(name) + 1);
	set_sin(&ifr.ifr_addr, NAT_ADDR);
	if (ioctl(fd, SIOCSIFADDR, &ifr) < 0) fail_errno("net=nat: SIOCSIFADDR");
	set_sin(&ifr.ifr_netmask, NAT_MASK);
	if (ioctl(fd, SIOCSIFNETMASK, &ifr) < 0) fail_errno("net=nat: SIOCSIFNETMASK");
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) fail_errno("net=nat: SIOCGIFFLAGS");
	ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
	if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) fail_errno("net=nat: SIOCSIFFLAGS");
	memset(&rt, 0, sizeof rt);
	set_sin(&rt.rt_dst, "0.0.0.0");
	set_sin(&rt.rt_genmask, "0.0.0.0");
	set_sin(&rt.rt_gateway, NAT_GW);
	rt.rt_flags = RTF_UP | RTF_GATEWAY;
	rt.rt_dev = name;
	if (ioctl(fd, SIOCADDRT, &rt) < 0 && errno != EEXIST) fail_errno("net=nat: default route");
	close(fd);
}

/* the guest's resolver: a file in the initrd bound over the root's /etc/resolv.conf when that is
 * a plain file; a symlink (systemd-resolved) or none is left alone, said on stderr */
static void nat_resolv(void)
{
	struct stat st;
	FILE *f;

	if (lstat("/newroot/etc/resolv.conf", &st) < 0 || !S_ISREG(st.st_mode)) {
		fprintf(stderr, "qinit: net=nat: /etc/resolv.conf is not a plain file, DNS " NAT_DNS " not set\n");
		return;
	}
	if (!(f = fopen("/resolv.conf", "w"))) fail_errno("/resolv.conf");
	fputs("nameserver " NAT_DNS "\n", f);
	if (fclose(f) != 0) fail_errno("/resolv.conf");
	if (mount("/resolv.conf", "/newroot/etc/resolv.conf", NULL, MS_BIND, NULL) < 0)
		fail_errno("net=nat: bind /etc/resolv.conf");
	mount(NULL, "/newroot/etc/resolv.conf", NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL);
}

/* the exec agent: commands the host sends on the juno.exec port run next to the payload */
static int find_port(char *dev, size_t n)
{
	DIR *d = opendir("/sys/class/virtio-ports");
	struct dirent *e;
	int found = -1;

	if (!d) return -1;
	while (found < 0 && (e = readdir(d))) {
		char path[300], name[64] = "";
		FILE *f;

		if (e->d_name[0] == '.') continue;
		snprintf(path, sizeof path, "/sys/class/virtio-ports/%s/name", e->d_name);
		if (!(f = fopen(path, "r"))) continue;
		if (fgets(name, sizeof name, f)) name[strcspn(name, "\n")] = 0;
		fclose(f);
		if (!strcmp(name, QX_PORT)) {
			snprintf(dev, n, "/dev/%s", e->d_name);
			found = 0;
		}
	}
	closedir(d);
	return found;
}

static int put_all(int fd, const void *p, size_t n)
{
	const char *b = p;

	while (n) {
		ssize_t w = write(fd, b, n);

		if (w < 0 && errno == EINTR) continue;
		if (w <= 0) return -1;
		b += w; n -= (size_t)w;
	}
	return 0;
}

static int qx_send(int fd, int type, const void *p, uint32_t n)
{
	unsigned char h[QX_HDR];

	h[0] = (unsigned char)type;
	qx_put32(h + 1, n);
	if (put_all(fd, h, sizeof h) < 0) return -1;
	return n ? put_all(fd, p, n) : 0;
}

/* inner=ns: the command runs in a cell of its own, root only inside a user namespace mapped
 * onto the owner of the working directory (nobody when that is root), with fresh mount, pid,
 * ipc and uts namespaces and no way back to privilege. Called in the forked child: it returns
 * in the cell's first process, the child itself leaves with that process's status. */
static int write_file(const char *path, const char *s)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0) return -1;
	n = write(fd, s, strlen(s));
	close(fd);
	return n == (ssize_t)strlen(s) ? 0 : -1;
}

static void __attribute__((noreturn)) cell_fail(const char *what)
{
	fprintf(stderr, "juno: inner cell: %s: %s\n", what, strerror(errno));
	_exit(126);
}

/* the payload's user (uid=/gid= of the cfg): guest root drops to it just before exec. With
 * inner=ns the cell takes those ids as its own instead (enter_cell), where the one mapped id
 * already makes the payload that user, root inside. */
static int drop_user(void)
{
	if (setgroups(0, NULL) < 0) return -1;
	if (setgid((gid_t)C.gid) < 0) return -1;
	if (setuid((uid_t)C.uid) < 0) return -1;
	return 0;
}

static void enter_cell(const char *cwd)
{
	struct stat st;
	uid_t uid = 65534;
	gid_t gid = 65534;
	char map[64];
	pid_t pid;
	int status;

	if (strcmp(C.inner, "ns")) return;
	if (C.uid_set && C.uid) {	/* the image's user owns the cell, never guest root */
		uid = (uid_t)C.uid;
		gid = (gid_t)C.gid;
	} else if (!stat(cwd[0] ? cwd : "/", &st) && st.st_uid) { uid = st.st_uid; gid = st.st_gid; }
	if (setgroups(0, NULL) < 0 || setresgid(gid, gid, gid) < 0 || setresuid(uid, uid, uid) < 0)
		cell_fail("drop to the cell user");
	prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);	/* the id change cleared it: the id maps want it */
	if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS) < 0)
		cell_fail("unshare");
	snprintf(map, sizeof map, "0 %u 1\n", (unsigned)uid);
	if (write_file("/proc/self/setgroups", "deny") < 0 || write_file("/proc/self/uid_map", map) < 0)
		cell_fail("uid_map");
	snprintf(map, sizeof map, "0 %u 1\n", (unsigned)gid);
	if (write_file("/proc/self/gid_map", map) < 0) cell_fail("gid_map");
	prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
	if ((pid = fork()) < 0) cell_fail("fork");
	if (pid) {
		while (waitpid(pid, &status, 0) < 0)
			if (errno != EINTR) _exit(126);
		if (WIFSIGNALED(status)) _exit(128 + WTERMSIG(status));
		_exit(WEXITSTATUS(status));
	}
	/* the pid namespace's first process: mounts private to the cell, its own /proc */
	prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0) cell_fail("make / private");
	if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0) cell_fail("mount /proc");
}

/* the inner cell, the cwd and the user: what every exec (the payload and a command the host
 * sends) does just before execvp */
static void enter_and_drop(const char *cwd)
{
	enter_cell(cwd);
	if (chdir(cwd[0] ? cwd : "/") < 0 && chdir("/") < 0) _exit(126);
	if ((C.uid_set || C.gid_set) && strcmp(C.inner, "ns") && drop_user() < 0) {
		fprintf(stderr, "qinit: user %lu:%lu: %s\n", C.uid, C.gid, strerror(errno));
		_exit(126);
	}
}

struct job { pid_t pid; int in, out, err; };

static void job_close(struct job *j)
{
	if (j->in >= 0) close(j->in);
	if (j->out >= 0) close(j->out);
	if (j->err >= 0) close(j->err);
	j->in = j->out = j->err = -1;
}

static void job_kill(struct job *j)
{
	if (j->pid > 0) {
		kill(-j->pid, SIGKILL);
		waitpid(j->pid, NULL, 0);
	}
	job_close(j);
	j->pid = -1;
}

static void job_start(struct job *j, unsigned char *p, uint32_t n, int port)
{
	char *argv[MAX_ARG + 1];
	int argc = 0, in[2], out[2], err[2];
	unsigned char st[4];

	for (uint32_t i = 0; i < n && argc < MAX_ARG; argc++) {
		argv[argc] = (char *)p + i;
		while (i < n && p[i]) i++;
		i++;
	}
	argv[argc] = NULL;
	if (!argc || p[n - 1] || pipe2(in, O_CLOEXEC) < 0) goto bad;
	if (pipe2(out, O_CLOEXEC) < 0) { close(in[0]); close(in[1]); goto bad; }
	if (pipe2(err, O_CLOEXEC) < 0) { close(in[0]); close(in[1]); close(out[0]); close(out[1]); goto bad; }
	j->pid = fork();
	if (!j->pid) {
		setsid();
		dup2(in[0], 0); dup2(out[1], 1); dup2(err[1], 2);
		signal(SIGPIPE, SIG_DFL);
		clearenv();
		for (int i = 0; i < C.nenv; i++) {
			char kv[VALLEN], *eq;

			snprintf(kv, sizeof kv, "%s", C.envs[i]);
			eq = strchr(kv, '=');
			*eq = 0;
			setenv(kv, eq + 1, 1);
		}
		if (!getenv("PATH")) setenv("PATH", PATH_DEF, 1);
		enter_and_drop(C.cwd);
		execvp(argv[0], argv);
		fprintf(stderr, "juno: exec %s: %s\n", argv[0], strerror(errno));
		_exit(127);
	}
	close(in[0]); close(out[1]); close(err[1]);
	j->in = in[1]; j->out = out[0]; j->err = err[0];
	if (j->pid < 0) { job_close(j); goto bad; }
	return;
bad:
	j->pid = -1;
	qx_put32(st, 127u << 8);
	qx_send(port, QX_EXIT, st, 4);
}

/* one frame from the host */
static void on_frame(struct job *j, int type, unsigned char *p, uint32_t n, int port)
{
	if (type == QX_RESET) {
		job_kill(j);
		qx_send(port, QX_RESET_ACK, p, n);
	} else if (type == QX_EXEC && j->pid < 0 && n) {
		job_start(j, p, n, port);
	} else if (type == QX_STDIN && j->in >= 0) {
		if (!n || put_all(j->in, p, n) < 0) { close(j->in); j->in = -1; }
	} else if (type == QX_SIGNAL && j->pid > 0 && n == 1) {
		kill(-j->pid, p[0]);
	}
}

static void __attribute__((noreturn)) exec_agent(void)
{
	static unsigned char buf[QX_HDR + QX_MAX];
	struct job j = { -1, -1, -1, -1 };
	char dev[300];
	size_t have = 0;
	int port = -1;

	signal(SIGPIPE, SIG_IGN);
	for (int tries = 0; find_port(dev, sizeof dev) < 0; tries++) {
		if (tries > 50) _exit(0);	/* no port: an old host, nothing to serve */
		usleep(20000);
	}
	if ((port = open(dev, O_RDWR | O_CLOEXEC)) < 0) _exit(0);
	for (;;) {
		struct pollfd pf[3] = { { port, POLLIN, 0 }, { j.out, POLLIN, 0 }, { j.err, POLLIN, 0 } };

		if (poll(pf, 3, -1) < 0) { if (errno == EINTR) continue; _exit(1); }
		for (int s = 1; s < 3; s++) {
			char out[65536];
			ssize_t r;

			if (!pf[s].revents) continue;
			r = read(pf[s].fd, out, sizeof out);
			if (r > 0) {
				qx_send(port, s == 1 ? QX_STDOUT : QX_STDERR, out, (uint32_t)r);
			} else if (r == 0 || errno != EINTR) {
				close(pf[s].fd);
				if (s == 1) j.out = -1; else j.err = -1;
			}
		}
		if (j.pid > 0 && j.out < 0 && j.err < 0) {	/* both streams ended: the exit */
			int status = 0;
			unsigned char st[4];

			while (waitpid(j.pid, &status, 0) < 0 && errno == EINTR) ;
			qx_put32(st, (uint32_t)status);
			qx_send(port, QX_EXIT, st, 4);
			job_close(&j);
			j.pid = -1;
		}
		if (pf[0].revents & POLLIN) {
			ssize_t r = read(port, buf + have, sizeof buf - have);

			if (r > 0) have += (size_t)r;
			while (have >= QX_HDR) {
				uint32_t n = qx_get32(buf + 1);

				if (n > QX_MAX) { have = 0; break; }	/* garbage: wait for a reset */
				if (have < QX_HDR + n) break;
				on_frame(&j, buf[0], buf + QX_HDR, n, port);
				memmove(buf, buf + QX_HDR + n, have - QX_HDR - n);
				have -= QX_HDR + n;
			}
		} else if (pf[0].revents & (POLLHUP | POLLERR)) {
			/* no host on the port: drop a half-read frame, stop a running command, nap */
			have = 0;
			job_kill(&j);
			usleep(50000);
		}
	}
}

static void run(void)
{
	struct cfg *c = &C;
	char err[ERRLEN], dst[512];
	FILE *f;
	int rc;
	pid_t pid, agent;

	if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) < 0) fail_errno("mount devtmpfs on /dev");
	if (mount("proc", "/proc", "proc", 0, NULL) < 0) fail_errno("mount proc on /proc");
	if (mount("sysfs", "/sys", "sysfs", 0, NULL) < 0) fail_errno("mount sysfs on /sys");
	mount_cfg();
	if (!(f = fopen("/cfg/run", "r"))) fail_errno("open /cfg/run");
	rc = parse_file(c, f, err, sizeof err);
	fclose(f);
	if (rc < 0) fail(err);
	notice(c);
	/* the root, then everything the config puts inside it */
	if (mkdir_p("/newroot") < 0) fail_errno("mkdir /newroot");
	if (c->root_blk) {
		if (mount(c->root_dev, "/newroot", NULL, c->root_ro ? MS_RDONLY : 0, NULL) < 0) fail_errno(c->root_dev);
	} else if (c->root_layers) {
		mount_overlay(c);
	} else {
		mount_tag("root", "/newroot", c->root_ro, c);
	}
	/* tmpfs first: a share below one (a workspace under /tmp) must stay visible */
	for (int i = 0; i < c->ntmp; i++)
		if (mount("tmpfs", newroot(dst, sizeof dst, c->tmps[i]), "tmpfs", 0, NULL) < 0)
			fail_errno(dst);
	for (int i = 0; i < c->nmnt; i++)
		mount_tag(c->mnts[i].tag, newroot(dst, sizeof dst, c->mnts[i].dst), c->mnts[i].ro, c);
	if (!strcmp(c->net, "nat")) {
		nat_modules();	/* the modules live in the initrd, gone after the switch */
		nat_resolv();
	}
	move_into("/dev");
	move_into("/proc");
	move_into("/sys");
	/* become the guest */
	/* switch_root, not a bare chroot: a chrooted process may not create a user namespace,
	 * and the inner cell needs one */
	if (chdir("/newroot") < 0) fail_errno("chdir /newroot");
	if (mount(".", "/", NULL, MS_MOVE, NULL) < 0) fail_errno("move /newroot to /");
	if (chroot(".") < 0) fail_errno("chroot /newroot");
	if (chdir(c->cwd[0] ? c->cwd : "/") < 0 && chdir("/") < 0) fail_errno("chdir");
	if (c->hostname[0] && sethostname(c->hostname, strlen(c->hostname)) < 0) fail_errno("sethostname");
	loopback_up();
	if (!strcmp(c->net, "nat")) nat_up();
	/* the exec agent, then the command */
	agent = fork();
	if (!agent) exec_agent();
	pid = fork();
	if (pid < 0) fail_errno("fork");
	if (!pid) {
		clearenv();
		for (int i = 0; i < c->nenv; i++) {
			char *eq = strchr(c->envs[i], '=');
			*eq = 0;
			setenv(c->envs[i], eq + 1, 1);
		}
		if (!getenv("PATH")) setenv("PATH", PATH_DEF, 1);
		enter_and_drop(c->cwd);
		execvp(c->argv[0], c->argv);
		_exit(127);
	}
	/* PID 1: reap every child, leave with the payload's status */
	for (;;) {
		int status = 0;
		pid_t w = waitpid(-1, &status, 0);

		if (w < 0 && errno != EINTR) fail_errno("waitpid");
		if (w == pid) {
			if (WIFEXITED(status)) finish(WEXITSTATUS(status));
			if (WIFSIGNALED(status)) finish(128 + WTERMSIG(status));
			finish(125);
		}
	}
}

int main(int argc, char **argv)
{
	char err[ERRLEN];
	FILE *f;
	int rc;

	if (argc == 3 && !strcmp(argv[1], "--check")) {
		if (!(f = fopen(argv[2], "r"))) {
			fprintf(stderr, "qinit: %s: %s\n", argv[2], strerror(errno));
			return 2;
		}
		rc = parse_file(&C, f, err, sizeof err);
		fclose(f);
		if (rc < 0) { fprintf(stderr, "qinit: %s\n", err); return 2; }
		notice(&C);
		print_plan(&C);
		return 0;
	}
	if (argc != 1) { fprintf(stderr, "usage: qinit [--check FILE]\n"); return 2; }
	run();
	return 0;
}
