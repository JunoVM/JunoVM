/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* The docker backend: the cell runs as a container of the local docker daemon, driven through
 * the docker CLI (argv, never a shell). The root is an image already in the daemon
 * (docker.image = REF); the container is juno-NAME, labelled juno.cell=NAME. */
#include "internal.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifndef _WIN32
#include <poll.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#endif

#define STOP_GRACE_MS 10000
#define LOGS_DRAIN_MS 5000
#define LABEL "juno.cell"

static int refuse(const char *key, const char *why)
{
	juno_seterr("docker backend: '%s' %s", key, why);
	return -ENOTSUP;
}

static _Thread_local char preset_caveats[512];

static bool preset_ok(const juno_spec *s, const char *what)
{
	size_t used = strlen(preset_caveats);

	if (!s->preset_used)
		return false;
	snprintf(preset_caveats + used, sizeof preset_caveats - used,
		 "caveat: %s not applied: docker is the boundary\n", what);
	return true;
}

int juno_docker_caveats(char *report, size_t len)
{
	if (!len)
		return 0;
	snprintf(report, len, "%s", preset_caveats);
	return (int)strlen(report);
}

static bool has(const char *s, const char *chars)
{
	return s && strpbrk(s, chars);
}

static int docker_validate(const juno_spec *s)
{
	preset_caveats[0] = 0;
	for (int i = 0; i < QO_QEMU_MAX; i++)
		if (s->qemu_opt[i])
			return refuse(juno_qemu_keys[i], "belongs to the qemu backend");
	for (char *const *a = s->argv; a && *a; a++)
		if (strchr(*a, '\n'))
			return refuse("argv", "contains a newline");
	for (int i = 0; i < s->nenv; i++)
		if (strchr(s->env[i], '\n') || !strchr(s->env[i], '='))
			return refuse("env", "needs KEY=VALUE without a newline");
	if (has(s->cwd, "\n") || has(s->hostname, "\n"))
		return refuse("cwd/hostname", "contains a newline");
	if (s->root_kind == JUNO_ROOT_IMAGE)
		return refuse("root = image", "is not loaded into docker; docker load the image and set docker.image = REF");
	if (s->root_kind == JUNO_ROOT_DIR)
		return refuse("root = dir", "is ns/qemu-only (set docker.image = REF)");
	if (s->root_kind == JUNO_ROOT_OVERLAY || s->nlayers)
		return refuse("root = overlay", "is ns-only (set docker.image = REF)");
	if (!s->qemu_opt[QO_DOCKER_IMAGE]) {
		juno_seterr("docker backend: docker.image = REF is required (an image already in the local daemon; the host root is never shared)");
		return -EINVAL;
	}
	if (s->tty)
		return refuse("tty", "is not supported yet");
	if (s->nll && !preset_ok(s, "landlock rules"))
		return refuse("landlock", "is ns-only");
	if (s->apparmor && !s->apparmor_opt)
		return refuse("apparmor", "is ns-only (docker applies its own profile)");
	if (s->keepcaps)
		return refuse("keep-cap", "is ns-only (the container drops every capability)");
	if (s->seccomp == JUNO_SECCOMP_STRICT && !preset_ok(s, "seccomp = strict"))
		return refuse("seccomp = strict", "is ns-only (docker's default profile applies)");
	if (s->seccomp == JUNO_SECCOMP_ALLOWLIST || s->seccomp == JUNO_SECCOMP_LEARN || s->seccomp == JUNO_SECCOMP_FILE)
		return refuse("seccomp = allowlist/learn/file", "is ns-only (docker's default profile applies)");
	if (s->idmap_full && !preset_ok(s, "idmap = full"))
		return refuse("idmap = full", "is ns-only");
	if (s->compat32)
		return refuse("compat32", "is ns-only");
	if (s->compat_pids)
		return refuse("compat-pids", "is ns-only");
	if (s->nesting)
		return refuse("nesting", "is ns-only");
	if (s->nfds)
		return refuse("pass_fd", "is ns-only (file descriptors cannot reach a container through the CLI)");
	if (s->delegate || s->deleg_cells || s->deleg_mem || s->deleg_pids || s->deleg_disk)
		return refuse("delegate", "is ns-only");
	if (s->parent)
		return refuse("parent", "is ns-only");
	if (s->limit_set[JUNO_LIMIT_DISK])
		return refuse("disk-max", "is ns-only");
	if (s->init_dump_set && !preset_ok(s, "init-dumpable"))
		return refuse("init-dumpable", "is ns-only");
	if (s->mem_fallback)
		return refuse("mem-fallback", "is ns-only");
	if (s->run_size)
		return refuse("run-size", "is ns-only");
	if (s->nsnap_inc)
		return refuse("snapshot-include", "is ns-only");
	if (s->n_deny || s->n_allow)
		return refuse("egress-deny/egress-allow", "are ns-only (pasta rules)");
	if (s->nproxy || s->nroutes || s->nrhdr || s->secret_source)
		return refuse("egress-proxy-allow/egress-route/secret-source", "are ns-only");
	if (s->net == JUNO_NET_HOST || s->net == JUNO_NET_SHARED)
		return refuse(s->net == JUNO_NET_HOST ? "net = host" : "net = shared", "is ns-only (use none or nat)");
	if (s->net == JUNO_NET_NAT && (s->nat_lan || s->nat_host))
		return refuse("net = nat:lan / nat:host", "is ns-only");
	if (s->npubs && s->net != JUNO_NET_NAT)
		return refuse("publish", "needs net = nat");
	for (int i = 0; i < s->npubs; i++)
		if (has(s->pubs[i], "\n/"))
			return refuse("publish", "bad value");
	for (int i = 0; i < s->nmounts; i++) {
		const struct juno_mount *m = &s->mounts[i];

		if (m->kind == JUNO_MOUNT_MASK)
			return refuse("mask", "is ns-only");
		if (m->kind == JUNO_MOUNT_COW)
			return refuse("bind-cow", "is ns-only");
		if (m->flags & JUNO_MNT_INTERNAL)
			return refuse(m->dst, "is an internal mount (broker sockets are ns-only)");
		if (has(m->src, ",\n") || has(m->dst, ",\n"))
			return refuse("bind/tmpfs", "path may not contain a comma or newline");
	}
	return 0;
}

struct vec { char **v; int n, cap; bool oom; };

static void add(struct vec *a, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void add(struct vec *a, const char *fmt, ...)
{
	va_list ap;
	char *s;

	if (a->oom)
		return;
	va_start(ap, fmt);
	if (vasprintf(&s, fmt, ap) < 0)
		s = NULL;
	va_end(ap);
	if (s && a->n + 2 > a->cap) {
		int cap = a->cap ? a->cap * 2 : 64;
		char **v = realloc(a->v, (size_t)cap * sizeof *v);

		if (!v) {
			free(s);
			s = NULL;
		} else {
			a->v = v;
			a->cap = cap;
		}
	}
	if (!s) {
		a->oom = true;
		return;
	}
	a->v[a->n++] = s;
	a->v[a->n] = NULL;
}

static void vec_free(struct vec *a)
{
	for (int i = 0; i < a->n; i++)
		free(a->v[i]);
	free(a->v);
	memset(a, 0, sizeof *a);
}

/* docker run -d ... for the spec; NAME is the cell name (container juno-NAME). ENVFILE holds
 * the env, one KEY=VALUE per line, so values never sit in an argv. */
static int run_argv(const juno_spec *s, const char *name, const char *envfile, struct vec *a)
{
	add(a, "docker");
	add(a, "run");
	add(a, "-d");
	add(a, "--name=juno-%s", name);
	add(a, "--label=" LABEL "=%s", name);
	add(a, "--pull=never");
	add(a, "--read-only");
	add(a, "--cap-drop=ALL");
	add(a, "--security-opt=no-new-privileges");
	add(a, "--log-driver=local");	/* docker logs needs a driver it can read back */
	if (s->init != JUNO_INIT_NONE)
		add(a, "--init");
	if (s->user_set)
		add(a, "--user=%d:%d", s->uid, s->gid);
	else
		add(a, "--user=%u:%u", (unsigned)getuid(), (unsigned)getgid());
	add(a, "--network=%s", s->net == JUNO_NET_NAT ? "bridge" : "none");
	for (int i = 0; i < s->npubs; i++)
		add(a, "--publish=%s%s", strchr(s->pubs[i], '.') ? "" : "127.0.0.1:", s->pubs[i]);
	if (s->hostname)
		add(a, "--hostname=%s", s->hostname);
	if (s->limit_set[JUNO_LIMIT_MEMORY]) {
		add(a, "--memory=%llu", (unsigned long long)s->limit[JUNO_LIMIT_MEMORY]);
		add(a, "--memory-swap=%llu", (unsigned long long)s->limit[JUNO_LIMIT_MEMORY]);
	}
	if (s->limit_set[JUNO_LIMIT_PIDS])
		add(a, "--pids-limit=%llu", (unsigned long long)s->limit[JUNO_LIMIT_PIDS]);
	if (s->limit_set[JUNO_LIMIT_CPU_WEIGHT]) {
		unsigned long long sh = s->limit[JUNO_LIMIT_CPU_WEIGHT] * 1024 / 100;

		add(a, "--cpu-shares=%llu", sh < 2 ? 2 : sh);
	}
	if (s->limit_set[JUNO_LIMIT_NOFILE])
		add(a, "--ulimit=nofile=%llu:%llu", (unsigned long long)s->limit[JUNO_LIMIT_NOFILE],
		    (unsigned long long)s->limit[JUNO_LIMIT_NOFILE]);
	if (s->shm_size)
		add(a, "--shm-size=%llu", (unsigned long long)s->shm_size);
	if (s->tmp_size)
		add(a, "--mount=type=tmpfs,dst=/tmp,tmpfs-size=%llu", (unsigned long long)s->tmp_size);
	else
		add(a, "--mount=type=tmpfs,dst=/tmp");
	for (int i = 0; i < s->nmounts; i++) {
		const struct juno_mount *m = &s->mounts[i];

		if (m->kind == JUNO_MOUNT_BIND)
			add(a, "--mount=type=bind,src=%s,dst=%s%s", m->src, m->dst, m->flags & JUNO_MNT_RO ? ",readonly" : "");
		else if (s->tmpfs_size)
			add(a, "--mount=type=tmpfs,dst=%s,tmpfs-size=%llu", m->dst, (unsigned long long)s->tmpfs_size);
		else
			add(a, "--mount=type=tmpfs,dst=%s", m->dst);
	}
	if (s->nenv)
		add(a, "--env-file=%s", envfile);
	if (s->cwd)
		add(a, "--workdir=%s", s->cwd);
	add(a, "--entrypoint=%s", s->argv[0]);
	add(a, "%s", s->qemu_opt[QO_DOCKER_IMAGE]);
	for (char *const *p = s->argv + 1; *p; p++)
		add(a, "%s", *p);
	if (a->oom) {
		vec_free(a);
		juno_seterr("docker backend: out of memory");
		return -ENOMEM;
	}
	return 0;
}

static int docker_dry_run(const juno_spec *s, FILE *out)
{
	struct vec a = { 0 };
	int rc = run_argv(s, juno_cell_name_hint ? juno_cell_name_hint : "@CELL@", "@ENVFILE@", &a);

	if (rc)
		return rc;
	fputs("# run\n", out);
	for (int i = 0; i < a.n; i++)
		fprintf(out, "%s\n", a.v[i]);
	vec_free(&a);
	if (s->nenv) {
		fputs("# env-file (names only)\n", out);
		for (int i = 0; i < s->nenv; i++)
			fprintf(out, "%.*s\n", (int)strcspn(s->env[i], "="), s->env[i]);
	}
	return 0;
}

static bool on_path(const char *bin)
{
	const char *path = getenv("PATH");
	char buf[4096];

	while (path && *path) {
		size_t l = strcspn(path, ":");

		if (l && snprintf(buf, sizeof buf, "%.*s/%s", (int)l, path, bin) < (int)sizeof buf &&
		    !access(buf, X_OK))
			return true;
		path += l + (path[l] == ':');
	}
	return false;
}

static int docker_probe(char *report, size_t len)
{
	snprintf(report, len,
		"backend: docker (the docker CLI on PATH: %s)\n"
		"caveat: the docker daemon is root-equivalent: anyone who can reach its socket owns the host; juno adds no boundary of its own\n"
		"caveat: the root is an image already in the daemon (docker.image = REF), read-only, never pulled; host-ro, dir, overlay and image roots are rejected\n"
		"caveat: every capability is dropped, no-new-privileges is set, docker's default seccomp and apparmor profiles apply\n"
		"caveat: net = nat is docker's bridge: it reaches the LAN and the host, unlike juno's nat; publish binds 127.0.0.1 unless an address is given\n"
		"caveat: env reaches docker through a private --env-file, never an argv, but docker inspect shows it to anyone with daemon access\n"
		"caveat: docker reports a signal death as exit 128+N; juno turns 129-159 back into that signal, so a payload exiting 129-159 itself reads as signalled; 125 means docker itself failed\n"
		"caveat: exec has no tty, and a caller that hangs up does not kill the command in the container\n"
		"caveat: landlock, masks, nesting, idmap, keep-cap, egress policy and delegation are rejected (ns-only)\n",
		on_path("docker") ? "found" : "not found");
	return 0;
}

#ifndef _WIN32

static void close_from3(void)
{
	if (syscall(SYS_close_range, 3U, ~0U, 0U) < 0)
		for (int fd = 3; fd < 1024; fd++)
			close(fd);
}

/* Run a docker command; its stdout lands in OUT (may be NULL), stderr in ERR. Returns the
 * wait status, or -errno. */
static int run_quiet(char *const argv[], char *out, size_t outlen, char *err, size_t errlen)
{
	int po[2], pe[2], status;
	size_t no = 0, ne = 0;
	pid_t pid;

	if (pipe2(po, O_CLOEXEC) < 0)
		return -errno;
	if (pipe2(pe, O_CLOEXEC) < 0) {
		close(po[0]);
		close(po[1]);
		return -errno;
	}
	pid = fork();
	if (pid < 0) {
		status = -errno;
		close(po[0]); close(po[1]); close(pe[0]); close(pe[1]);
		return status;
	}
	if (!pid) {
		int nul = open("/dev/null", O_RDONLY);

		dup2(nul, 0);
		dup2(po[1], 1);
		dup2(pe[1], 2);
		close_from3();
		execvp(argv[0], argv);
		_exit(127);
	}
	close(po[1]);
	close(pe[1]);
	for (struct pollfd pf[2] = { { po[0], POLLIN, 0 }, { pe[0], POLLIN, 0 } }; pf[0].fd >= 0 || pf[1].fd >= 0;) {
		char tmp[1024];

		if (poll(pf, 2, -1) < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		for (int i = 0; i < 2; i++) {
			ssize_t r;

			if (pf[i].fd < 0 || !pf[i].revents)
				continue;
			r = read(pf[i].fd, tmp, sizeof tmp);
			if (r <= 0) {
				close(pf[i].fd);
				pf[i].fd = -1;
				continue;
			}
			char *dst = i ? err : out;
			size_t cap = i ? errlen : outlen, *have = i ? &ne : &no;

			if (dst && cap) {
				size_t n = (size_t)r < cap - 1 - *have ? (size_t)r : cap - 1 - *have;

				memcpy(dst + *have, tmp, n);
				*have += n;
			}
		}
	}
	if (out && outlen)
		out[no] = 0;
	if (err && errlen)
		err[ne] = 0;
	while (waitpid(pid, &status, 0) < 0)
		if (errno != EINTR)
			return -errno;
	return status;
}

static int docker_cmd(const char *a0, const char *a1, const char *a2, const char *a3, const char *a4)
{
	char *argv[] = { "docker", (char *)a0, (char *)a1, (char *)a2, (char *)a3, (char *)a4, NULL };

	return run_quiet(argv, NULL, 0, NULL, 0);
}

static void trim(char *s)
{
	size_t l = strlen(s);

	while (l && (s[l - 1] == '\n' || s[l - 1] == '\r' || s[l - 1] == ' '))
		s[--l] = 0;
}

static bool valid_name(const char *n)
{
	if (!*n || strlen(n) > 200)
		return false;
	for (; *n; n++)
		if (!((*n >= 'a' && *n <= 'z') || (*n >= 'A' && *n <= 'Z') || (*n >= '0' && *n <= '9') || strchr("_.-", *n)))
			return false;
	return true;
}

/* A container left behind by a supervisor that died: removed only when it carries our label. */
static void drop_stale(const char *cname, const char *name)
{
	char *argv[] = { "docker", "inspect", "--type=container", "--format={{index .Config.Labels \"" LABEL "\"}}",
			 (char *)cname, NULL };
	char out[256];

	if (run_quiet(argv, out, sizeof out, NULL, 0) != 0)
		return;
	trim(out);
	if (!strcmp(out, name))
		docker_cmd("rm", "-f", cname, NULL, NULL);
}

/* The cell's process: follows the logs to the cell's stdio and exits with the container's code. */
static void __attribute__((noreturn)) follower(const char *cname, const int stdio[3])
{
	char *logs[] = { "docker", "logs", "--follow", (char *)cname, NULL };
	char *waitv[] = { "docker", "wait", (char *)cname, NULL };
	char out[64];
	int fds[3], status, code;
	pid_t lp;

	for (int i = 0; i < 3; i++)
		fds[i] = stdio[i] >= 0 ? fcntl(stdio[i], F_DUPFD_CLOEXEC, 3) : -1;
	for (int i = 0; i < 3; i++)
		if (fds[i] >= 0 && dup2(fds[i], i) < 0)
			_exit(125);
	close_from3();
	signal(SIGPIPE, SIG_IGN);
	lp = fork();
	if (!lp) {
		signal(SIGPIPE, SIG_DFL);
		int nul = open("/dev/null", O_RDONLY);

		dup2(nul, 0);
		if (nul > 2)
			close(nul);
		execvp(logs[0], logs);
		_exit(127);
	}
	status = run_quiet(waitv, out, sizeof out, NULL, 0);
	code = status == 0 ? atoi(out) : 125;
	/* the follower ends with the container; a stuck one is cut off */
	if (lp > 0) {
		for (int ms = 0; ms < LOGS_DRAIN_MS; ms += 50) {
			if (waitpid(lp, NULL, WNOHANG) == lp) {
				lp = 0;
				break;
			}
			usleep(50000);
		}
		if (lp) {
			kill(lp, SIGKILL);
			waitpid(lp, NULL, 0);
		}
	}
	/* docker wait says 128+N for a signal death: die by N so the supervisor sees a signal */
	if (code > 128 && code < 160 && code - 128 != SIGSTOP && code - 128 != SIGTSTP &&
	    code - 128 != SIGTTIN && code - 128 != SIGTTOU && code - 128 != SIGCHLD &&
	    code - 128 != SIGCONT && code - 128 != SIGURG && code - 128 != SIGWINCH) {
		struct rlimit nocore = { 0, 0 };
		sigset_t all;

		setrlimit(RLIMIT_CORE, &nocore);
		signal(code - 128, SIG_DFL);
		sigfillset(&all);
		sigprocmask(SIG_UNBLOCK, &all, NULL);
		raise(code - 128);
	}
	_exit(code & 0xff);
}

/* The env file for docker run --env-file: private, read once by the CLI, then unlinked. */
static int write_envfile(const juno_spec *s, char *path, size_t len)
{
	const char *dir = getenv("XDG_RUNTIME_DIR");
	FILE *f;
	int fd;

	if (!dir || *dir != '/')
		dir = "/tmp";
	if (snprintf(path, len, "%s/juno-docker-env.XXXXXX", dir) >= (int)len)
		return -ENAMETOOLONG;
	fd = mkostemp(path, O_CLOEXEC);	/* mode 0600 */
	if (fd < 0)
		return -errno;
	if (!(f = fdopen(fd, "w"))) {
		close(fd);
		unlink(path);
		return -ENOMEM;
	}
	for (int i = 0; i < s->nenv; i++)
		fprintf(f, "%s\n", s->env[i]);
	if (fclose(f) != 0) {
		unlink(path);
		return -EIO;
	}
	return 0;
}

static int docker_start(const juno_spec *s, juno_cell *c)
{
	char cname[256], err[512], id[128], anon[40], envfile[4096] = "";
	const char *name = juno_cell_name_hint;
	struct vec a = { 0 };
	int rc, status;
	pid_t pid;

	c->tmofd = c->ttyfd = -1;
	if (!name) {
		unsigned r = 0;

		if (getrandom(&r, sizeof r, 0) != sizeof r)
			r = (unsigned)juno_now_ms();
		snprintf(anon, sizeof anon, "anon-%d-%08x", (int)getpid(), r);
		name = anon;
	}
	if (!valid_name(name)) {
		juno_seterr("docker backend: cell name '%s' is not a valid container name", name);
		return -EINVAL;
	}
	snprintf(cname, sizeof cname, "juno-%s", name);
	if (s->nenv && (rc = write_envfile(s, envfile, sizeof envfile))) {
		juno_seterr("docker backend: env file: %s", strerror(-rc));
		return rc;
	}
	if ((rc = run_argv(s, name, envfile, &a))) {
		if (*envfile)
			unlink(envfile);
		return rc;
	}
	drop_stale(cname, name);
	fflush(NULL);
	status = run_quiet(a.v, id, sizeof id, err, sizeof err);
	vec_free(&a);
	if (*envfile)
		unlink(envfile);
	if (status != 0) {
		trim(err);
		if (status < 0)
			juno_seterr("docker backend: docker: %s", strerror(-status));
		else
			juno_seterr("docker backend: docker run failed: %s", *err ? err : "(no message)");
		docker_cmd("rm", "-f", cname, NULL, NULL);	/* created but not started */
		return status < 0 ? status : -EIO;
	}
	if (!(c->workdir = strdup(cname))) {	/* the container name, for kill/exec/release */
		docker_cmd("rm", "-f", cname, NULL, NULL);
		juno_seterr("docker backend: out of memory");
		return -ENOMEM;
	}
	pid = fork();
	if (pid < 0) {
		rc = -errno;
		juno_seterr("docker backend: fork: %s", strerror(-rc));
		docker_cmd("rm", "-f", cname, NULL, NULL);
		free(c->workdir);
		c->workdir = NULL;
		return rc;
	}
	if (!pid)
		follower(cname, s->stdio);
	c->pid = pid;
	c->pidfd = c->ipidfd = (int)syscall(SYS_pidfd_open, pid, 0);
	if (s->limit_set[JUNO_LIMIT_TIMEOUT_MS])
		c->deadline_ms = juno_now_ms() + s->limit[JUNO_LIMIT_TIMEOUT_MS];
	return 0;
}

static int docker_kill(juno_cell *c, int sig)
{
	char arg[32];
	int st;

	if (c->done || !c->workdir)
		return -ESRCH;
	snprintf(arg, sizeof arg, "--signal=%d", sig);
	st = docker_cmd("kill", arg, c->workdir, NULL, NULL);
	return st == 0 ? 0 : st < 0 ? st : -ESRCH;
}

static int reap(juno_cell *c)
{
	int st;
	pid_t got = waitpid(c->pid, &st, WNOHANG);

	if (got < 0)
		return -errno;
	if (!got)
		return 0;
	c->status = st;
	c->done = true;
	return 1;
}

static int docker_wait(juno_cell *c, int *status, int timeout_ms)
{
	uint64_t until = timeout_ms < 0 ? 0 : juno_now_ms() + (uint64_t)timeout_ms;

	while (!c->done) {
		uint64_t now = juno_now_ms(), next = 0;
		int ms = -1, rc;

		if (c->deadline_ms && !c->timed_out)
			next = c->deadline_ms;
		if (until && (!next || until < next))
			next = until;
		if (next)
			ms = next > now ? (int)(next - now) : 0;
		if (c->pidfd >= 0) {
			struct pollfd pf = { c->pidfd, POLLIN, 0 };

			if (poll(&pf, 1, ms) < 0 && errno != EINTR)
				return -errno;
		} else if (poll(NULL, 0, ms < 0 || ms > 200 ? 200 : ms) < 0 && errno != EINTR) {
			return -errno;
		}
		if ((rc = reap(c)) < 0)
			return rc;
		if (rc)
			break;
		now = juno_now_ms();
		if (c->deadline_ms && !c->timed_out && now >= c->deadline_ms) {
			c->timed_out = true;
			until = 0;
			docker_kill(c, SIGKILL);
		} else if (until && now >= until && !c->timed_out) {
			return -ETIMEDOUT;
		}
	}
	if (status)
		*status = c->status;
	return 0;
}

static int docker_exec(juno_cell *c, char *const argv[], int *status)
{
	struct vec a = { 0 };
	pid_t pid;
	int st;

	if (!c->workdir || c->done) {
		juno_seterr("docker backend: the cell is not running");
		return -ESRCH;
	}
	if (!argv || !argv[0]) {
		juno_seterr("docker backend: exec: bad argv");
		return -EINVAL;
	}
	add(&a, "docker");
	add(&a, "exec");
	add(&a, "-i");
	if (c->exec_user_set)
		add(&a, "--user=%d:%d", c->exec_uid, c->exec_gid);
	add(&a, "%s", c->workdir);
	for (char *const *p = argv; *p; p++)
		add(&a, "%s", *p);
	if (a.oom) {
		vec_free(&a);
		juno_seterr("docker backend: out of memory");
		return -ENOMEM;
	}
	fflush(NULL);
	pid = fork();
	if (pid < 0) {
		st = -errno;
		vec_free(&a);
		return st;
	}
	if (!pid) {
		close_from3();
		execvp(a.v[0], a.v);
		_exit(127);
	}
	vec_free(&a);
	for (;;) {
		pid_t got = waitpid(pid, &st, WNOHANG);

		if (got == pid)
			break;
		if (got < 0 && errno != EINTR)
			return -errno;
		if (juno_exec_caller_fd >= 0) {
			struct pollfd pf = { juno_exec_caller_fd, POLLRDHUP, 0 };

			if (poll(&pf, 1, 100) > 0 && (pf.revents & (POLLRDHUP | POLLHUP | POLLERR))) {
				kill(pid, SIGKILL);
				waitpid(pid, NULL, 0);
				juno_seterr("docker backend: exec: the caller hung up");
				return -ECANCELED;
			}
		} else {
			usleep(20000);
		}
	}
	*status = st;
	return 0;
}

static void docker_release(juno_cell *c)
{
	if (!c->done && c->pid > 0) {
		docker_kill(c, SIGTERM);
		if (docker_wait(c, NULL, STOP_GRACE_MS) == -ETIMEDOUT) {
			docker_kill(c, SIGKILL);
			if (docker_wait(c, NULL, STOP_GRACE_MS) == -ETIMEDOUT) {
				kill(c->pid, SIGKILL);
				waitpid(c->pid, NULL, 0);
			}
		}
	}
	if (c->workdir) {
		docker_cmd("rm", "-f", c->workdir, NULL, NULL);
		free(c->workdir);
		c->workdir = NULL;
	}
	if (c->pidfd >= 0)
		close(c->pidfd);
	c->pidfd = c->ipidfd = -1;
}

#else
static int docker_start(const juno_spec *s, juno_cell *c)
{
	(void)s; (void)c;
	juno_seterr("docker backend: not implemented on this host; use --dry-run");
	return -ENOTSUP;
}
static int docker_kill(juno_cell *c, int sig) { (void)c; (void)sig; return -ENOTSUP; }
static int docker_wait(juno_cell *c, int *st, int t) { (void)c; (void)st; (void)t; return -ENOTSUP; }
static void docker_release(juno_cell *c) { (void)c; }
#endif

const struct juno_backend juno_docker_backend = {
	.name = "docker",
	.probe = docker_probe,
	.start = docker_start,
	.kill = docker_kill,
	.wait = docker_wait,
#ifndef _WIN32
	.exec = docker_exec,
#endif
	.release = docker_release,
	.validate = docker_validate,
	.dry_run = docker_dry_run,
};
