/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* The guest init: the static /init of the initrd. It mounts the base filesystems, reads the
 * config from the cfg share, sets the guest up from it and execs the command; as PID 1 it
 * reaps every child and leaves with the payload's status.
 * usage: qinit [--check FILE]  check parses with the same parser and prints the plan only:
 * nothing is mounted, nothing chroots, nothing reboots. */
#include <errno.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define ERRLEN 256
#define MAX_MNT 64
#define MAX_TMP 64
#define MAX_ENV 64
#define MAX_ARG 64
#define VALLEN 512
#define P9DATA "trans=virtio,msize=262144"
#define PATH_DEF "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

struct mnt { char tag[64]; char dst[256]; int ro; };

struct cfg {
	int root_blk, root_ro, pids_set, nmnt, ntmp, nenv, nargs;	/* root defaults to ro */
	unsigned long pids;
	char root_dev[128], share[16], hostname[256], cwd[256], net[8], tty[8];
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

	if (nf == 2 && !strcmp(f[0], "root")) {
		if (parse_mode(f[1], &ro, err, n) < 0) return -1;
		c->root_blk = 0; c->root_ro = ro;
		return 0;
	}
	if (nf == 3 && !strcmp(f[0], "blk")) {
		if (f[1][0] != '/') return errf(err, n, "root device must be a path, got '%s'", f[1]);
		if (parse_mode(f[2], &ro, err, n) < 0) return -1;
		c->root_blk = 1; c->root_ro = ro;
		snprintf(c->root_dev, sizeof c->root_dev, "%s", f[1]);
		return 0;
	}
	return errf(err, n, "root must be TAG:ro|rw or blk:DEVICE:ro|rw");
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
	else printf("root root %s\n", c->root_ro ? "ro" : "rw");
	for (int i = 0; i < c->nmnt; i++)
		printf("mount %s %s %s\n", c->mnts[i].tag, c->mnts[i].dst, c->mnts[i].ro ? "ro" : "rw");
	for (int i = 0; i < c->ntmp; i++) printf("tmpfs %s\n", c->tmps[i]);
	if (c->hostname[0]) printf("hostname %s\n", c->hostname);
	if (c->cwd[0]) printf("cwd %s\n", c->cwd);
	if (c->net[0]) printf("net %s\n", c->net);
	for (int i = 0; i < c->nenv; i++) printf("env %s\n", c->envs[i]);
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

static void run(void)
{
	struct cfg *c = &C;
	char err[ERRLEN], dst[512];
	FILE *f;
	int rc;
	pid_t pid;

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
	} else {
		mount_tag("root", "/newroot", c->root_ro, c);
	}
	for (int i = 0; i < c->nmnt; i++)
		mount_tag(c->mnts[i].tag, newroot(dst, sizeof dst, c->mnts[i].dst), c->mnts[i].ro, c);
	for (int i = 0; i < c->ntmp; i++)
		if (mount("tmpfs", newroot(dst, sizeof dst, c->tmps[i]), "tmpfs", 0, NULL) < 0)
			fail_errno(dst);
	move_into("/dev");
	move_into("/proc");
	move_into("/sys");
	/* become the guest */
	if (chroot("/newroot") < 0) fail_errno("chroot /newroot");
	if (chdir(c->cwd[0] ? c->cwd : "/") < 0 && chdir("/") < 0) fail_errno("chdir");
	if (c->hostname[0] && sethostname(c->hostname, strlen(c->hostname)) < 0) fail_errno("sethostname");
	loopback_up();
	if (!strcmp(c->net, "nat")) fprintf(stderr, "qinit: nat not configured yet\n");
	/* the command */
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
