/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "juno.h"
/* libjuno internal (src/qemu.c): the boot inside the qemu host cell */
int juno_qemu_host(const char *rundir, const char *timeout_ms);
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <termios.h>
#include <time.h>
#include <sys/ioctl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/wait.h>
#include <unistd.h>

/* capabilities of `juno sh --chroot --as-root`: enough for apt and dpkg, nothing more */
static const char *const sh_root_caps[] = { "chown", "fowner", "dac_override", "setuid", "setgid" };

#define EXIT_USAGE 2
#define EXIT_FAILED 125
#define EXIT_TIMED_OUT 124
#define CAP_SYS_ADMIN_NUMBER 21
#define OPTION_NAME_MAX 64
#define DEFAULT_STOP_SECONDS 10

/* the cell that signals and Ctrl-C are relayed to */
static juno_cell *foreground_cell;

static void relay_signal(int sig)
{
	if (foreground_cell)
		juno_cell_kill(foreground_cell, sig);
}

static volatile sig_atomic_t window_resized;
static void on_winch(int sig) { (void)sig; window_resized = 1; }

static void copy_window_size(int master)
{
	struct winsize size;

	if (ioctl(0, TIOCGWINSZ, &size) == 0)
		ioctl(master, TIOCSWINSZ, &size);
}

/* Relay the caller's terminal to a pty master until the process behind it is done. */
static void tty_relay(int master, int done_fd)
{
	struct termios saved, raw;
	struct sigaction action = { .sa_handler = on_winch };
	int is_raw = 0, stdin_closed = 0, feed_stdin = isatty(0);
	char buf[4096];

	sigemptyset(&action.sa_mask);
	sigaction(SIGWINCH, &action, NULL);
	if (isatty(0) && tcgetattr(0, &saved) == 0) {
		raw = saved;
		cfmakeraw(&raw);
		tcsetattr(0, TCSANOW, &raw);
		is_raw = 1;
	}
	copy_window_size(master);

	for (;;) {
		struct pollfd fds[3] = {
			/* a pipe on stdin is left alone: it is ours after the cell (the cow review) */
			{ !feed_stdin || stdin_closed ? -1 : 0, POLLIN, 0 },
			{ master, POLLIN, 0 }, { done_fd, POLLIN, 0 },
		};

		if (window_resized) {
			window_resized = 0;
			copy_window_size(master);
		}
		if (poll(fds, 3, -1) < 0)
			continue;

		if (fds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
			ssize_t got = read(master, buf, sizeof buf);

			if (got <= 0 || write(1, buf, got) < 0)
				break;
			continue;
		}
		if (feed_stdin && fds[0].revents & (POLLIN | POLLHUP)) {
			ssize_t got = read(0, buf, sizeof buf);

			if (got > 0) {
				if (write(master, buf, got) < 0)
					break;
			} else {
				stdin_closed = 1;
			}
		}
		if (fds[2].revents) {	/* done: drain what is left */
			ssize_t got;

			fcntl(master, F_SETFL, fcntl(master, F_GETFL) | O_NONBLOCK);
			while ((got = read(master, buf, sizeof buf)) > 0) {
				if (write(1, buf, got) < 0)
					break;
			}
			break;
		}
	}
	if (is_raw)
		tcsetattr(0, TCSANOW, &saved);
}

static int json_mode;

static void json_str(FILE *out, const char *text)
{
	fputc('"', out);
	for (const unsigned char *c = (const unsigned char *)text; *c; c++) {
		if (*c == '"' || *c == '\\')
			fprintf(out, "\\%c", *c);
		else if (*c < 0x20)
			fprintf(out, "\\u%04x", *c);
		else
			fputc(*c, out);
	}
	fputc('"', out);
}

/* {"ok":false,"err":{"code":...,"msg":...}} on stdout */
static void json_error(int err, const char *msg)
{
	printf("{\"ok\":false,\"err\":{\"code\":\"%s\",\"msg\":", juno_err_code(err < 0 ? -err : err));
	json_str(stdout, msg);
	puts("}}");
}

static int usage(void)
{
	fputs("usage: juno probe [--backend ns|qemu|docker] | probe --keys [BACKEND] | version\n"
	      "       juno run [options] [--backend ns|qemu|docker] [--dry-run] [--quiet] -- cmd [args...]\n"
	      "       juno sh [--hide PATH] [--ro PATH] [--rw PATH] [--cow PATH] [--allow ...] [-- cmd]\n"
	      "       juno sh --chroot DIR [--as-root] [--overlay] [--compat] [-- cmd]\n"
	      "       juno tmux [juno sh options] [--one-cell] [-- tmux args]\n"
	      "       juno ps | status NAME | exec NAME -- cmd | stop NAME [--time S]\n"
	      "       juno kill NAME [SIG] | logs [-f] NAME | rm [-f] NAME | net ls | net rm NAME\n"
	      "       juno up DIR | down DIR | exec [-t] [--user U[:G]] NAME -- cmd\n"
	      "       juno events [--log] NAME | policy check FILE [run options]\n"
	      "       juno snapshot NAME TAG | snapshots NAME | snapshot-rm NAME TAG | restore NAME TAG\n"
	      "       juno fork NAME TAG NEW [-d] [run options] [-- cmd]\n"
	      "       juno image import FILE|DIR NAME | image ls | image inspect NAME | image rm NAME\n"
	      "       --json (run -d --name, ps, rm, up, down, snapshot*, restore, fork -d): result on stdout\n"
	      "run options: --name NAME  -d  --spec FILE  --root host-ro|dir:PATH|overlay[:UPPER]|image:NAME\n"
	      "  --layer PATH  --overlay DST:LOWER[:LOWER...]  --bind SRC:DST  --bind-ro SRC:DST  --bind-cow SRC:DST[:UPPER]\n  --tmpfs DST  --net none|host|shared:NAME\n"
	      "  --publish [ADDR:]HOSTPORT:CELLPORT  --hostname N  --env K=V  --cwd P  --mem BYTES\n"
	      "  --pids N  --nofile N  --cpu-weight N  --timeout SECONDS  --seccomp default|strict|off|allowlist|learn|file:PATH\n"
	      "  --keep-cap CAP  --landlock-ro PATH  --landlock-rw PATH  --init tiny|none  --init-dumpable yes|no  --nesting\n"
	      "  --restart no|on-failure|always  --max-restarts N  --compat32  --legacy  --legacy-layers FILE  --legacy-home DIR[:SKEL]  -t\n"
	      "  --mount allow  --userspec USER[:GROUP]  --groups G1,G2  --host-ns pid|net|ipc|uts  --isolate\n"
	      "  --proc fresh|host|none  --sys none|host  --dev cell|host|none  --device PATH  --pristine-root yes  --ctty keep\n"
	      "  --ns child  --ns-cap fd:N\n"
	      "  --net nat[:lan|:host]  --mem-fallback rlimit  --tmp-size N  --run-size N  --shm-size N\n"
	      "  --log-max N  --egress-deny CIDR  --egress-allow CIDR  --egress-proxy-allow HOST:PORT\n"
	      "  --egress-route NAME=https://HOST[:PORT][/BASE]  --egress-route-header NAME:Header=secret:NAME\n"
	      "  --secret-source file:DIR|env:PREFIX\n"
	      "  --idmap full|single  --user UID[:GID]  --preset agent|service  --workspace DIR\n"
	      "  --broker SOCKET  --mask PATH  --mask-opt PATH  --policy FILE  --snapshot-include CELLPATH\n"
	      "  --apparmor PROFILE  --apparmor-opt PROFILE\n", stderr);
	return EXIT_USAGE;
}

static int fail(const char *what, int err)
{
	if (json_mode) {
		char msg[600];

		snprintf(msg, sizeof msg, "%s: %s", what, juno_error()[0] ? juno_error() : strerror(-err));
		json_error(err, msg);
		return EXIT_FAILED;
	}
	fprintf(stderr, "juno: %s: %s\n", what, juno_error()[0] ? juno_error() : strerror(-err));
	return EXIT_FAILED;
}

static int exit_code(int status)
{
	return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

/* Options of "juno run" that take a value (--name and --spec are handled separately). */
static const char *const value_options[] = {
	"root", "layer", "bind", "bind-ro", "bind-cow", "tmpfs", "net", "hostname", "env", "cwd", "mem", "pids",
	"nofile", "cpu-weight", "timeout", "seccomp", "keep-cap", "landlock-ro", "landlock-rw", "init", "init-dumpable",
	"publish", "restart", "backend", "qemu.arch", "qemu.machine", "qemu.kernel", "qemu.initrd",
	"qemu.image", "qemu.share", "qemu.cpus", "qemu.image-cache", "qemu.host-cell", "qemu.inner", "docker.image", "max-restarts", "idmap", "user", "preset", "workspace", "broker",
	"mem-fallback", "tmp-size", "run-size", "shm-size", "tmpfs-size", "log-max", "egress-deny",
	"egress-allow", "egress-proxy-allow", "mask", "mask-opt", "policy", "egress-route",
	"egress-route-header", "secret-source", "snapshot-include", "delegate", "delegate-max-cells", "delegate-max-mem",
	"delegate-max-pids", "delegate-max-disk", "disk-max", "apparmor", "apparmor-opt",
	"overlay", "mount", "userspec", "groups", "host-ns", "proc", "sys", "dev", "device", "pristine-root", "ctty", "ns", "ns-cap",
};

static int is_value_option(const char *key)
{
	if (!strcmp(key, "name") || !strcmp(key, "spec"))
		return 1;
	for (size_t i = 0; i < sizeof value_options / sizeof *value_options; i++) {
		if (!strcmp(value_options[i], key))
			return 1;
	}
	return 0;
}

struct run_args {
	const char *name;
	int detach;
	int tty;
	int dry_run, quiet;
};

/* Start from --spec FILE if given (the last one wins), else an empty spec. */
static int load_base_spec(int argc, char **argv, juno_spec **spec)
{
	int rc;

	for (int i = 0; i < argc && strcmp(argv[i], "--"); i++) {
		if (!strcmp(argv[i], "--spec") && i + 1 < argc) {
			if (*spec) {
				juno_spec_free(*spec);
				*spec = NULL;
			}
			rc = juno_spec_load(argv[i + 1], spec);
			if (rc)
				return fail("spec", rc);
		}
	}
	if (!*spec && !(*spec = juno_spec_new()))
		return fail("spec", -ENOMEM);
	return 0;
}

/* --legacy: shared host pids and ipc, the session's nexus devices and runtime dir, the real
 * root and home, the caller's own uid/gid mapped as itself. */
static int apply_legacy(juno_spec *spec)
{
	char buf[PATH_MAX + 32], run[64];
	const char *home = getenv("HOME");
	int uid = (int)getuid();
	int rc;

	rc = juno_spec_set_option(spec, "root", "dir:/");
	rc |= juno_spec_set_option(spec, "host-ns", "pid");
	rc |= juno_spec_set_option(spec, "host-ns", "ipc");
	rc |= juno_spec_set_option(spec, "dev", "host");
	rc |= juno_spec_set_option(spec, "net", "host");
	snprintf(buf, sizeof buf, "%d:%d", uid, (int)getgid());
	rc |= juno_spec_set_option(spec, "user", buf);
	snprintf(buf, sizeof buf, "/run/user/%d", uid);
	snprintf(run, sizeof run, "/run/user/%d:/run/user/%d", uid, uid);
	rc |= juno_spec_set_option(spec, "bind", run);
	snprintf(buf, sizeof buf, "XDG_RUNTIME_DIR=/run/user/%d", uid);
	rc |= juno_spec_set_option(spec, "env", buf);
	if (home) {
		snprintf(buf, sizeof buf, "HOME=%s", home);
		rc |= juno_spec_set_option(spec, "env", buf);
	}
	/* Reads and exec anywhere; writes only to home, /tmp, the runtime dir and the devices. */
	rc |= juno_spec_set_option(spec, "landlock-ro", "/");
	if (home)
		rc |= juno_spec_set_option(spec, "landlock-rw", home);
	snprintf(buf, sizeof buf, "/run/user/%d", uid);
	rc |= juno_spec_set_option(spec, "landlock-rw", buf);
	for (int i = 0; i < 5; i++) {
		static const char *const opt[] = { "/tmp", "/dev/shm", "/dev/null", "/dev/zero", "/dev/urandom" };

		if (!access(opt[i], F_OK))
			rc |= juno_spec_set_option(spec, "landlock-rw", opt[i]);
	}
	for (int i = 0; i < 3; i++) {
		static const char *const dev[] = { "/dev/nexus", "/dev/nexus_area", "/dev/nexus_node_monitor" };

		if (!access(dev[i], F_OK))
			rc |= juno_spec_set_option(spec, "landlock-rw", dev[i]);
	}
	return rc ? -EINVAL : 0;
}

/* Copy a skeleton tree (dirs, files, symlinks) into dst; existing entries are left alone. */
static int copy_skel(const char *src, const char *dst)
{
	DIR *d = opendir(src);
	struct dirent *e;
	int rc = 0;

	if (!d)
		return -errno;
	if (mkdir(dst, 0755) < 0 && errno != EEXIST) {
		closedir(d);
		return -errno;
	}
	while (!rc && (e = readdir(d))) {
		char from[PATH_MAX], to[PATH_MAX];
		struct stat st;

		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		snprintf(from, sizeof from, "%s/%s", src, e->d_name);
		snprintf(to, sizeof to, "%s/%s", dst, e->d_name);
		if (lstat(from, &st) < 0)
			continue;
		if (S_ISDIR(st.st_mode)) {
			rc = copy_skel(from, to);
		} else if (S_ISLNK(st.st_mode)) {
			char target[PATH_MAX];
			ssize_t n = readlink(from, target, sizeof target - 1);

			if (n > 0) {
				target[n] = 0;
				if (symlink(target, to) < 0 && errno != EEXIST)
					rc = -errno;
			}
		} else if (S_ISREG(st.st_mode)) {
			int in = open(from, O_RDONLY | O_CLOEXEC);
			int out = open(to, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, st.st_mode & 0777);
			char buf[16384];
			ssize_t n;

			if (out < 0 && errno != EEXIST)
				rc = -errno;
			while (in >= 0 && out >= 0 && (n = read(in, buf, sizeof buf)) > 0) {
				if (write(out, buf, n) != n) {
					rc = -EIO;
					break;
				}
			}
			if (in >= 0)
				close(in);
			if (out >= 0)
				close(out);
		}
	}
	closedir(d);
	return rc;
}

/* --legacy-layers FILE: /boot/system in the cell is an overlay of the layers listed in FILE
 * (one absolute path per line, topmost first). The host /boot is the kernel directory, so
 * the cell gets its own /boot. */
static int legacy_layers(juno_spec *spec, const char *file)
{
	struct stat st;
	char line[PATH_MAX], *lowers = NULL, *data = NULL, *apps = NULL, *opt = NULL;
	FILE *fp = fopen(file, "r");
	size_t len = 0, dlen = 0, alen = 0, cap = 0;
	int rc;

	if (!fp) {
		fprintf(stderr, "juno: %s: %s\n", file, strerror(errno));
		return -errno;
	}
	/* the lists grow with the file: they are not limited to one mount option page */
	fseek(fp, 0, SEEK_END);
	cap = (size_t)ftell(fp) * 2 + PATH_MAX + 64;
	rewind(fp);
	lowers = calloc(1, cap);
	data = calloc(1, cap);
	apps = calloc(1, cap);
	opt = calloc(1, cap);
	if (!lowers || !data || !apps || !opt) {
		fclose(fp);
		free(lowers);
		free(data);
		free(apps);
		free(opt);
		return -ENOMEM;
	}
	while (fgets(line, sizeof line, fp)) {
		size_t n = strcspn(line, "\n");

		line[n] = 0;
		if (!n || line[0] == '#')
			continue;
		if (line[0] != '/') {
			rc = -EINVAL;
			goto out;
		}
		len += snprintf(lowers + len, cap - len, "%s%s", len ? ":" : "", line);
		/* legacy apps look for their data under the native data directory too */
		snprintf(opt, cap, "%s/data", line);
		if (!stat(opt, &st) && S_ISDIR(st.st_mode))
			dlen += snprintf(data + dlen, cap - dlen, "%s%s/data", dlen ? ":" : "", line);
		/* and the apps directory: bundles name /system/apps/NAME */
		snprintf(opt, cap, "%s/apps", line);
		if (!stat(opt, &st) && S_ISDIR(st.st_mode))
			alen += snprintf(apps + alen, cap - alen, "%s%s/apps", alen ? ":" : "", line);
	}
	if (!len) {
		rc = -EINVAL;
		goto out;
	}
	rc = juno_spec_set_option(spec, "tmpfs", "/boot");
	snprintf(opt, cap, "/boot/system:%s", lowers);
	rc |= juno_spec_set_option(spec, "overlay", opt);
	if (!rc && dlen) {
		snprintf(opt, cap, "/system/data:%s:/system/data", data);
		rc |= juno_spec_set_option(spec, "overlay", opt);
	}
	if (!rc && alen) {
		snprintf(opt, cap, "/system/apps:%s:/system/apps", apps);
		rc |= juno_spec_set_option(spec, "overlay", opt);
	}
	rc = rc ? -EINVAL : 0;
out:
	fclose(fp);
	free(lowers);
	free(data);
	free(apps);
	free(opt);
	return rc;
}

/* --legacy-home DIR[:SKEL]: /boot/home is DIR (made from SKEL when missing); DIR/var is
 * /boot/system/var, which the base layer provides as an empty directory. */
static int legacy_home(juno_spec *spec, const char *value)
{
	char dir[PATH_MAX], opt[PATH_MAX + 32];
	const char *skel = strchr(value, ':');
	struct stat st;
	int rc = 0;

	snprintf(dir, sizeof dir, "%.*s", skel ? (int)(skel - value) : (int)strlen(value), value);
	if (dir[0] != '/')
		return -EINVAL;
	if (stat(dir, &st) < 0) {
		char *slash;

		for (slash = dir + 1; (slash = strchr(slash, '/')); slash++) {
			*slash = 0;
			mkdir(dir, 0755);
			*slash = '/';
		}
		rc = skel ? copy_skel(skel + 1, dir) : (mkdir(dir, 0755) < 0 ? -errno : 0);
		if (rc)
			return rc;
	}
	snprintf(opt, sizeof opt, "%s:/boot/home", dir);
	rc = juno_spec_set_option(spec, "bind", opt);
	rc |= juno_spec_set_option(spec, "landlock-rw", dir);
	/* /boot/system is read-only; its var (logs, caches) is per user, kept beside the home */
	snprintf(opt, sizeof opt, "%s/var", dir);
	if (stat(opt, &st) < 0)
		mkdir(opt, 0755);
	snprintf(opt, sizeof opt, "%s/var/log", dir);
	if (stat(opt, &st) < 0)
		mkdir(opt, 0755);
	snprintf(opt, sizeof opt, "%s/var:/boot/system/var", dir);
	rc |= juno_spec_set_option(spec, "bind", opt);
	/* a bind mount is walked from its own root: the rule on DIR does not reach it */
	snprintf(opt, sizeof opt, "%s/var", dir);
	rc |= juno_spec_set_option(spec, "landlock-rw", opt);
	/* the native find_directory answers /system/var/log (= /var/log) for the system log
	 * directory: the same per-user log directory is bound there */
	snprintf(opt, sizeof opt, "%s/var/log:/var/log", dir);
	rc |= juno_spec_set_option(spec, "bind", opt);
	snprintf(opt, sizeof opt, "%s/var/log", dir);
	rc |= juno_spec_set_option(spec, "landlock-rw", opt);
	rc |= juno_spec_set_option(spec, "env", "HOME=/boot/home");
	return rc ? -EINVAL : 0;
}

/* Presets come first, everything else overrides them. */
static int apply_presets(int argc, char **argv, juno_spec *spec)
{
	for (int i = 0; i < argc && strcmp(argv[i], "--"); i++) {
		if (!strcmp(argv[i], "--preset") && i + 1 < argc) {
			int rc = juno_spec_apply_preset(spec, argv[i + 1]);

			if (rc)
				return fail("preset", rc);
		}
	}
	return 0;
}

/* Parse the options before "--". On success *command_index is where "--" sits (or argc). */
static int parse_run_options(int argc, char **argv, juno_spec *spec, struct run_args *args, int *command_index)
{
	int i;

	for (i = 0; i < argc && strcmp(argv[i], "--"); i++) {
		char *arg = argv[i];
		char *equals = strchr(arg, '=');
		char *value = NULL;
		char key[OPTION_NAME_MAX];
		size_t key_len;
		int rc;

		if (!strcmp(arg, "-d") || !strcmp(arg, "--detach")) {
			args->detach = 1;
			continue;
		}
		if (!strcmp(arg, "--nesting")) {
			juno_spec_set_nesting(spec, 1);
			continue;
		}
		if (!strcmp(arg, "--delegate")) {
			rc = juno_spec_set_option(spec, "delegate", "yes");
			if (rc)
				return fail("delegate", rc);
			continue;
		}
		if (!strcmp(arg, "--isolate")) {
			if (juno_spec_set_option(spec, "isolate", "yes"))
				return fail("isolate", -EINVAL);
			continue;
		}
		if (!strcmp(arg, "--legacy")) {
			rc = apply_legacy(spec);
			if (rc)
				return fail("legacy", rc);
			continue;
		}
		if ((!strcmp(arg, "--legacy-layers") || !strcmp(arg, "--legacy-home")) && i + 1 < argc) {
			rc = !strcmp(arg, "--legacy-layers") ? legacy_layers(spec, argv[i + 1])
							     : legacy_home(spec, argv[i + 1]);
			if (rc)
				return fail("legacy", rc);
			i++;
			continue;
		}
		if (!strcmp(arg, "--compat32")) {
			rc = juno_spec_set_compat32(spec, 1);
			if (rc)
				return fail("compat32", rc);
			continue;
		}
		if (!strcmp(arg, "--dry-run")) {
			args->dry_run = 1;
			continue;
		}
		if (!strcmp(arg, "--quiet")) {
			args->quiet = 1;
			continue;
		}
		if (!strcmp(arg, "-t") || !strcmp(arg, "--tty")) {
			args->tty = 1;
			continue;
		}
		if (strncmp(arg, "--", 2)) {
			fprintf(stderr, "juno: unexpected argument %s\n", arg);
			return usage();
		}

		key_len = equals ? (size_t)(equals - arg) : strlen(arg);
		if (key_len < 3 || key_len - 2 >= sizeof key) {
			fprintf(stderr, "juno: unknown option %s\n", arg);
			return usage();
		}
		memcpy(key, arg + 2, key_len - 2);
		key[key_len - 2] = 0;
		if (!is_value_option(key)) {
			fprintf(stderr, "juno: unknown option %s\n", arg);
			return usage();
		}

		if (equals) {
			value = equals + 1;
		} else if (i + 1 < argc) {
			value = argv[++i];
		} else {
			fprintf(stderr, "juno: %s needs a value\n", arg);
			return usage();
		}

		if (!strcmp(key, "name"))
			args->name = value;
		else if (!strcmp(key, "keep-cap") && juno_cap_from_name(value) == CAP_SYS_ADMIN_NUMBER)
			fputs("juno: warning: --keep-cap sys_admin lets the cell remount --bind-ro mounts "
			      "read-write and reach far more of the kernel\n", stderr);

		/* --name, --spec and --preset were handled before */
		if (strcmp(key, "name") && strcmp(key, "spec") && strcmp(key, "preset") &&
		    juno_spec_set_option(spec, key, value)) {
			fprintf(stderr, "juno: %s\n", juno_error());
			return usage();
		}
	}
	*command_index = i;
	return 0;
}

/* Run in this process: relay signals to the cell and mirror its exit status. */
static int run_foreground(juno_spec *spec, const struct run_args *args)
{
	struct sigaction action = { .sa_handler = relay_signal, .sa_flags = SA_RESTART };
	juno_cell *cell;
	int status = 0, code, rc;

	rc = juno_start(spec, &cell);
	juno_spec_free(spec);
	if (rc) {
		fprintf(stderr, "juno: %s\n", juno_error());
		/* a start that died on the payload's exec exits 126/127 like chroot would */
		if (rc == 126 || rc == 127)
			return rc;
		return EXIT_FAILED;
	}

	foreground_cell = cell;
	sigemptyset(&action.sa_mask);
	sigaction(SIGINT, &action, NULL);
	sigaction(SIGTERM, &action, NULL);
	sigaction(SIGHUP, &action, NULL);

	if (args->tty)
		tty_relay(juno_cell_tty(cell), juno_cell_fd(cell));
	rc = juno_cell_wait(cell, &status, -1);
	if (rc)
		code = fail("wait", rc);
	else if (juno_cell_timed_out(cell))
		code = EXIT_TIMED_OUT;
	else
		code = exit_code(status);

	foreground_cell = NULL;
	juno_cell_free(cell);
	return code;
}

/* {"ok":true,"name":N,"pid":P,"supervisor":S} for a cell that was just started detached */
static void print_started(const char *name)
{
	char text[1024];
	int pid = 0, supervisor = 0;
	const char *p;

	if (juno_cell_status(name, text, sizeof text) == 0) {
		if ((p = strstr(text, "pid=")))
			pid = atoi(p + 4);
		if ((p = strstr(text, "supervisor=")))
			supervisor = atoi(p + 11);
	}
	fputs("{\"ok\":true,\"name\":", stdout);
	json_str(stdout, name);
	printf(",\"pid\":%d,\"supervisor\":%d}\n", pid, supervisor);
}

/* *owned receives the spec while this function still owns it, NULL once it has been consumed. */
static int run_command(int argc, char **argv, juno_spec **owned)
{
	juno_spec *spec = NULL;
	struct run_args args = { 0 };
	int command_index, rc;

	rc = load_base_spec(argc, argv, &spec);
	if (rc)
		return rc;
	*owned = spec;
	rc = apply_presets(argc, argv, spec);
	if (rc)
		return rc;
	rc = parse_run_options(argc, argv, spec, &args, &command_index);
	if (rc)
		return rc;

	if (command_index < argc && command_index + 1 < argc) {
		rc = juno_spec_set_argv(spec, argv + command_index + 1);
		if (rc)
			return fail("argv", rc);
	} else if (command_index < argc) {
		fputs("juno: no command given\n", stderr);
		return usage();
	}

	if (args.dry_run) {
		rc = juno_dry_run(spec, stdout);
		if (!rc && !args.quiet && strcmp(juno_spec_backend(spec), "ns")) {
			char report[2048];

			if (!juno_probe(juno_spec_backend(spec), report, sizeof report))
				fputs(report, stderr);
			/* keys a preset set that the backend does not apply, next to the static caveats */
			if (juno_qemu_caveats(report, sizeof report) > 0)
				fputs(report, stderr);
			if (juno_docker_caveats(report, sizeof report) > 0)
				fputs(report, stderr);
		}
		return rc ? fail("dry-run", rc) : 0;
	}
	if (json_mode && (!args.name || !args.detach)) {
		fputs("juno: run --json needs --name and -d\n", stderr);
		return EXIT_USAGE;
	}
	if (args.tty && args.name) {
		fputs("juno: -t does not combine with --name\n", stderr);
		return EXIT_USAGE;
	}
	if (args.tty)
		juno_spec_set_tty(spec, 1);

	if (args.name) {
		rc = juno_run_named(spec, args.name, args.detach);
		juno_spec_free(spec);
		*owned = NULL;
		if (rc == 0 && json_mode)
			print_started(args.name);
		if (rc > 0 && args.detach) {	/* 126/127: the payload could not be executed */
			char msg[600];

			snprintf(msg, sizeof msg, "run: %s", juno_error()[0] ? juno_error() : "the command could not be executed");
			if (json_mode)
				json_error(-ENOEXEC, msg);
			else
				fprintf(stderr, "juno: %s\n", msg);
			return rc;
		}
		return rc < 0 ? fail("run", rc) : rc;
	}
	if (args.detach) {
		fputs("juno: -d needs --name\n", stderr);
		return usage();
	}

	*owned = NULL;	/* run_foreground frees it */
	return run_foreground(spec, &args);
}

static int cmd_run(int argc, char **argv)
{
	juno_spec *owned = NULL;
	int rc = run_command(argc, argv, &owned);

	juno_spec_free(owned);
	return rc;
}

static int parse_signal(const char *text)
{
	static const struct { const char *name; int number; } signals[] = {
		{ "HUP", SIGHUP }, { "INT", SIGINT }, { "QUIT", SIGQUIT }, { "KILL", SIGKILL },
		{ "USR1", SIGUSR1 }, { "USR2", SIGUSR2 }, { "TERM", SIGTERM }, { "CONT", SIGCONT },
		{ "STOP", SIGSTOP },
	};

	if (isdigit((unsigned char)*text))
		return atoi(text);
	if (!strncasecmp(text, "SIG", 3))
		text += 3;
	for (size_t i = 0; i < sizeof signals / sizeof *signals; i++) {
		if (!strcasecmp(text, signals[i].name))
			return signals[i].number;
	}
	return -1;
}

static void print_row(const char *name, const char *state, int pid, long uptime, int restarts, const char *parent, void *userdata)
{
	if (json_mode) {
		int *count = userdata;

		fputs((*count)++ ? "," : "", stdout);
		fputs("{\"name\":", stdout);
		json_str(stdout, name);
		fputs(",\"state\":", stdout);
		json_str(stdout, state);
		printf(",\"pid\":%d,\"uptime\":%ld,\"restarts\":%d,\"parent\":", pid, uptime, restarts);
		json_str(stdout, parent);
		fputc('}', stdout);
		return;
	}
	printf("%-20s %-11s %-8d %-8ld %-8d %s\n", name, state, pid, uptime, restarts, parent);
}

static int cmd_net(int argc, char **argv)
{
	int rc;

	if (!strcmp(argv[2], "ls")) {
		char list[4096];

		juno_net_list(list, sizeof list);
		printf("NAME PID CELLS\n%s", list);
		return 0;
	}
	if (!strcmp(argv[2], "rm") && argc == 4) {
		rc = juno_net_remove(argv[3]);
		return rc ? fail("net rm", rc) : 0;
	}
	return usage();
}

/* src/image.c, not part of the public API */
int juno_image_import(const char *path, const char *name, char *digest, size_t digestlen);
int juno_image_list(int json, FILE *out);
int juno_image_inspect(const char *name, FILE *out);
int juno_image_rm(const char *name);

static int cmd_image(int argc, char **argv)
{
	const char *sub = argc >= 3 ? argv[2] : "";
	char digest[72] = "";
	int rc;

	if (!strcmp(sub, "import") && argc == 5) {
		rc = juno_image_import(argv[3], argv[4], digest, sizeof digest);
		if (rc)
			return fail("image import", rc);
		if (json_mode)
			printf("{\"ok\":true,\"name\":\"%s\",\"digest\":\"%s\"}\n", argv[4], digest);
		else
			printf("%s %s\n", argv[4], digest);
		return 0;
	}
	if (!strcmp(sub, "ls") && argc == 3)
		return juno_image_list(json_mode, stdout) ? fail("image ls", -EIO) : 0;
	if (!strcmp(sub, "inspect") && argc == 4)
		return (rc = juno_image_inspect(argv[3], stdout)) ? fail("image inspect", rc) : 0;
	if (!strcmp(sub, "rm") && argc == 4) {
		if ((rc = juno_image_rm(argv[3])))
			return fail("image rm", rc);
		if (json_mode)
			puts("{\"ok\":true}");
		return 0;
	}
	return usage();
}

static int cmd_rmtree(int argc, char **argv)
{
	int bad = 0;

	for (int i = 2; i < argc; i++) {
		if (juno_rmtree(argv[i])) {
			fprintf(stderr, "juno: rmtree %s: %s\n", argv[i], juno_error());
			bad = 1;
		}
	}
	return bad;
}

static int cmd_logs(int argc, char **argv)
{
	const char *name = argv[2];
	int follow = argc >= 4 && !strcmp(argv[3], "-f");
	int rc;

	if (!strcmp(argv[2], "-f")) {	/* juno logs -f NAME */
		if (argc < 4)
			return usage();
		name = argv[3];
		follow = 1;
	}
	rc = juno_cell_logs(name, follow, 1);
	return rc ? fail("logs", rc) : 0;
}

static int cmd_rm(int argc, char **argv)
{
	int force = !strcmp(argv[2], "-f");
	int rc;

	if (force && argc < 4)
		return usage();
	rc = juno_cell_remove(force ? argv[3] : argv[2], force);
	if (!rc && json_mode) {
		fputs("{\"ok\":true,\"name\":", stdout);
		json_str(stdout, force ? argv[3] : argv[2]);
		puts("}");
	}
	return rc ? fail("rm", rc) : 0;
}

struct exec_options {
	int tty;
	int uid, gid;
};

/* "exec [-t] [--user U[:G]] NAME -- cmd": consume the leading options, shifting argv. */
static int parse_exec_options(int *argc, char ***argv, struct exec_options *opts)
{
	while (*argc >= 4 && (!strcmp((*argv)[2], "-t") || !strcmp((*argv)[2], "--user"))) {
		if (!strcmp((*argv)[2], "-t")) {
			opts->tty = 1;
			(*argv)++;
			(*argc)--;
			continue;
		}
		if (*argc < 5)
			return -1;
		char *end;

		opts->uid = (int)strtol((*argv)[3], &end, 10);
		if (*end == ':')
			opts->gid = atoi(end + 1);
		*argv += 2;
		*argc -= 2;
	}
	return 0;
}

static int cmd_exec(int argc, char **argv, const struct exec_options *opts)
{
	const char *name = argv[2];
	int first = 3;
	juno_cell *cell;
	int status = 0, rc;

	if (first < argc && !strcmp(argv[first], "--"))
		first++;
	if (first >= argc)
		return usage();

	rc = juno_cell_open(name, &cell);
	if (rc)
		return fail("exec", rc);
	if (opts->uid >= 0)
		juno_cell_set_exec_user(cell, opts->uid, opts->gid);

	if (opts->tty) {
		int master, done;

		rc = juno_cell_exec_tty(cell, argv + first, &master, &done);
		if (rc) {
			juno_cell_free(cell);
			return fail("exec", rc);
		}
		tty_relay(master, done);
		rc = juno_cell_exec_wait(cell, done, &status);
		close(master);
	} else {
		rc = juno_cell_exec(cell, argv + first, &status);
	}
	juno_cell_free(cell);
	return rc ? fail("exec", rc) : exit_code(status);
}

/* "juno up|down DIR --json": the per-cell report lines ("NAME: what") as one object. */
static int cmd_updown_json(const char *cmd, const char *dir)
{
	char *buf = NULL, *line, *save;
	size_t size = 0;
	FILE *mem = open_memstream(&buf, &size);
	int rc, n = 0;

	if (!mem)
		return fail(cmd, -ENOMEM);
	rc = !strcmp(cmd, "up") ? juno_up(dir, mem) : juno_down(dir, mem);
	fclose(mem);
	if (rc == -ENOENT || (rc < 0 && !size)) {
		free(buf);
		return fail(cmd, rc);
	}
	printf("{\"ok\":%s,\"cells\":[", rc ? "false" : "true");
	for (line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
		char *colon = strstr(line, ": "), *what;
		const char *result;

		if (!colon)
			continue;
		*colon = 0;
		what = colon + 2;
		result = !strcmp(what, "started") ? "started" : !strcmp(what, "already running") ? "already_running" :
			 !strcmp(what, "stopped and removed") ? "removed" : !strcmp(what, "not present") ? "absent" :
			 "failed";
		printf("%s{\"name\":", n++ ? "," : "");
		json_str(stdout, line);
		printf(",\"result\":\"%s\"", result);
		if (!strcmp(result, "failed")) {
			fputs(",\"msg\":", stdout);
			json_str(stdout, !strncmp(what, "failed: ", 8) ? what + 8 : what);
		}
		fputc('}', stdout);
	}
	puts("]}");
	free(buf);
	return rc ? 1 : 0;
}

/* "policy check FILE [run options]": the verdict of FILE (and JUNO_POLICY) on the spec those options build */
static int cmd_policy(int argc, char **argv)
{
	struct run_args args = { 0 };
	juno_spec *spec = NULL;
	char key[64] = "";
	int command_index, rc;

	if (argc < 4 || strcmp(argv[2], "check"))
		return usage();
	rc = load_base_spec(argc - 4, argv + 4, &spec);
	if (!rc)
		rc = apply_presets(argc - 4, argv + 4, spec);
	if (!rc)
		rc = parse_run_options(argc - 4, argv + 4, spec, &args, &command_index);
	if (rc) {
		juno_spec_free(spec);
		return rc;
	}
	rc = juno_spec_set_policy(spec, argv[3]);
	if (rc) {
		juno_spec_free(spec);
		return fail("policy", rc);
	}
	rc = juno_spec_check_policy(spec, key, sizeof key);
	juno_spec_free(spec);
	if (rc && rc != -EKEYREJECTED)
		return fail("policy", rc);
	if (json_mode) {
		fputs(rc ? "{\"ok\":true,\"verdict\":\"denied\",\"key\":" : "{\"ok\":true,\"verdict\":\"allowed\"", stdout);
		if (rc) {
			json_str(stdout, key);
			fputs(",\"code\":\"POLICY_DENIED\",\"msg\":", stdout);
			json_str(stdout, juno_error());
		}
		puts("}");
	} else if (rc) {
		printf("denied: %s\n", juno_error());
	} else {
		puts("allowed");
	}
	return rc ? 1 : 0;
}

/* --- juno sh: a contained subshell as the user ---------------------------- */

#define SH_MAX_PATHS 64
#define SH_HIDE_DEFAULTS 7

struct sh_opts;

static int sh_cow_exit(struct sh_opts *o, const char *upper, const char *cow_parent, int rc);

struct sh_opts {
	char *hide[SH_MAX_PATHS];	/* paths made absent (mask-opt) */
	int nhide;
	char *ro[SH_MAX_PATHS];		/* paths bound read-only */
	int nro;
	char *rw[SH_MAX_PATHS];		/* paths bound read-write on top of a ro bind */
	int nrw;
	char *cow;			/* path shown through a copy-on-write layer */
	char *cow_upper;		/* the upper of that layer, when it was given */
	char *cow_keep;			/* keep the upper there instead of asking */
	char *allow[4];			/* "ssh-agent", "dbus", "display" */
	int nallow;
	int login;			/* run $SHELL -l -i */
	int clean_env;			/* minimal environment */
	const char *cmd;		/* -c CMD: run $SHELL -c CMD */
	int dry_run;			/* print the spec instead of running it */
	int nesting;			/* the run option was given: no uid switch */
	int chroot;			/* a real rootfs (root = dir:DIR): cwd /, no host binds */
	char *root;			/* DIR of --chroot */
	int as_root, overlay, compat;	/* the chroot extras, each implying chroot */
};

/* The value of a "--name=value" or "--name value" option; "--" is never a value. */
static char *sh_option_value(int argc, char **argv, int *i, const char *a, size_t name_len)
{
	if (a[name_len] == '=')
		return (char *)a + name_len + 1;
	if (*i + 1 >= argc)
		return NULL;
	if (!strcmp(argv[*i + 1], "--"))
		return name_len == 5 && !strncmp(a, "--cow", 5) ? (char *)"" : NULL;
	(*i)++;
	return argv[*i];
}

static int sh_add_path(char **list, int *n, const char *path)
{
	if (!path || path[0] != '/')
		return -1;
	if (*n >= SH_MAX_PATHS)
		return -1;
	list[*n] = strdup(path);
	if (!list[*n])
		return -1;
	(*n)++;
	return 0;
}

static int sh_has_path(char **list, int n, const char *path)
{
	for (int i = 0; i < n; i++) {
		if (!strcmp(list[i], path))
			return 1;
	}
	return 0;
}

/* list holds PATH or an ancestor of it */
static int sh_covers(const char *const *list, int n, const char *path)
{
	size_t len = strlen(path);

	for (int i = 0; i < n; i++) {
		size_t n2 = strlen(list[i]);

		if (n2 <= len && !strncmp(list[i], path, n2) && (n2 == len || path[n2] == '/'))
			return 1;
	}
	return 0;
}

static int sh_allowed(const struct sh_opts *o, const char *what)
{
	for (int i = 0; i < o->nallow; i++) {
		if (!strcmp(o->allow[i], what))
			return 1;
	}
	return 0;
}

static const char *const sh_hidden_default[SH_HIDE_DEFAULTS] = {
	".ssh", ".gnupg", ".config/junocode/secrets", ".local/share/juno",
	".mozilla", ".config/chromium", ".config/google-chrome",
};

/* The usual hidden paths, unless the conf said otherwise */
static void sh_add_defaults(struct sh_opts *o, const char *home)
{
	char full[4096];

	for (int i = 0; i < SH_HIDE_DEFAULTS; i++) {
		if ((size_t)snprintf(full, sizeof full, "%s/%s", home, sh_hidden_default[i]) >= sizeof full)
			continue;
		if (!sh_has_path(o->hide, o->nhide, full))
			sh_add_path(o->hide, &o->nhide, full);
	}
}

/* ~/.config/juno/sh.conf: "hide = PATH", "allow = WHAT", "hide-defaults = no" */
static int sh_read_conf(struct sh_opts *o)
{
	const char *home = getenv("HOME");
	char path[4096];
	FILE *fp;
	char *line = NULL;
	size_t cap = 0;
	int no_defaults = 0;
	int lineno = 0;
	char *key = NULL, *value = NULL;

	if (!home || home[0] != '/')
		return 0;
	if ((size_t)snprintf(path, sizeof path, "%s/.config/juno/sh.conf", home) >= sizeof path)
		return 0;
	fp = fopen(path, "re");
	if (!fp) {	/* no conf: the usual hidden paths still apply */
		sh_add_defaults(o, home);
		return 0;
	}
	while (getline(&line, &cap, fp) >= 0) {
		char *end;

		lineno++;
		line[strcspn(line, "\n")] = 0;
		key = line;
		while (*key == ' ' || *key == '\t')
			key++;
		if (!*key || *key == '#')
			continue;
		value = strchr(key, '=');
		if (!value) {
			fprintf(stderr, "juno: %s:%d: expected 'key = value'\n", path, lineno);
			fclose(fp);
			free(line);
			return -EINVAL;
		}
		for (end = value; end > key && (end[-1] == ' ' || end[-1] == '\t'); end--)
			;
		*end = 0;
		value++;
		while (*value == ' ' || *value == '\t')
			value++;
		if (!strcmp(key, "hide")) {
			if (*value && sh_add_path(o->hide, &o->nhide, value))
				goto bad;
		} else if (!strcmp(key, "allow")) {
			if (o->nallow >= 4 || !*value || (strcmp(value, "ssh-agent") && strcmp(value, "dbus") &&
							  strcmp(value, "display")))
				goto bad;
			o->allow[o->nallow++] = strdup(value);
		} else if (!strcmp(key, "hide-defaults")) {
			if (!strcmp(value, "no"))
				no_defaults = 1;
			else if (strcmp(value, "yes"))
				goto bad;
		} else {
			fprintf(stderr, "juno: %s:%d: unknown key '%s'\n", path, lineno, key);
			fclose(fp);
			free(line);
			return -EINVAL;
		}
	}
	free(line);
	fclose(fp);
	if (!no_defaults)
		sh_add_defaults(o, home);
	return 0;

bad:
	fprintf(stderr, "juno: %s:%d: bad value for '%s': '%s'\n", path, lineno, key, value);
	free(line);
	fclose(fp);
	return -EINVAL;
}

/* HOME, or the home of the user we run as */
static const char *sh_home(void)
{
	const char *home = getenv("HOME");

	if (home && home[0] == '/')
		return home;
	struct passwd *pw = getpwuid(getuid());

	return pw && pw->pw_dir && pw->pw_dir[0] == '/' ? pw->pw_dir : NULL;
}

/* PATH into an absolute host path: relative ones are taken against the caller's cwd */
static char *sh_abs_path(const char *path)
{
	char buf[4096];

	if (!path || !*path)
		return NULL;
	if (path[0] == '/')
		return strdup(path);
	if (!getcwd(buf, sizeof buf) ||
	    (size_t)snprintf(buf + strlen(buf), sizeof buf - strlen(buf), "/%s", path) >= sizeof buf - strlen(buf))
		return NULL;
	return strdup(buf);
}

/* The session socket variables are escape routes, so they are dropped: the session bus could
 * ask the user's systemd to run anything (systemd-run --user), the agent signs with the
 * user's keys, the display server takes input into other windows. */
static const char *const sh_session_vars[] = {
	"DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "WAYLAND_DISPLAY", "DISPLAY", "XDG_RUNTIME_DIR",
};

static void warn_allow(const char *what)
{
	if (!strcmp(what, "dbus"))
		fputs("juno: warning: --allow dbus exposes the session bus: it can start services on "
		      "your behalf (systemd-run --user)\n", stderr);
	else if (!strcmp(what, "ssh-agent"))
		fputs("juno: warning: --allow ssh-agent exposes the agent: it can sign with your keys\n", stderr);
	else if (!strcmp(what, "display"))
		fputs("juno: warning: --allow display exposes the display server: windows can be made "
		      "to receive input\n", stderr);
}

/* Is one of the --allow sockets inside XDG_RUNTIME_DIR? The dir then must not be masked. */
static int sh_socket_under_xdg(const struct sh_opts *o, const char *xdg)
{
	const char *paths[3];
	int n = 0;

	if (sh_allowed(o, "dbus")) {
		const char *addr = getenv("DBUS_SESSION_BUS_ADDRESS");

		paths[n++] = addr && !strncmp(addr, "unix:path=", 10) ? addr + 10 : xdg;
	}
	if (sh_allowed(o, "ssh-agent") && getenv("SSH_AUTH_SOCK"))
		paths[n++] = getenv("SSH_AUTH_SOCK");
	if (sh_allowed(o, "display") && getenv("WAYLAND_DISPLAY")) {
		/* a relative wayland socket name always lives under the runtime dir */
		paths[n++] = xdg;
	}
	for (int i = 0; i < n; i++) {
		if (paths[i] && !strncmp(paths[i], xdg, strlen(xdg)))
			return 1;
	}
	return 0;
}

/* Bind the socket (or the directory of sockets) the opt-in reopens, at its own host path. */
static int sh_allow_binds(juno_spec *spec, const struct sh_opts *o)
{
	const char *xdg = getenv("XDG_RUNTIME_DIR");
	char arg[4200];
	const char *bus = NULL;
	int rc = 0;

	if (sh_allowed(o, "dbus")) {
		const char *addr = getenv("DBUS_SESSION_BUS_ADDRESS");

		if (addr && !strncmp(addr, "unix:path=", 10))
			bus = addr + 10;
		else if (xdg)
			bus = xdg;	/* the socket is $XDG_RUNTIME_DIR/bus; bound below */
		if (bus) {
			if (snprintf(arg, sizeof arg, "%s:%s", bus, bus) < (int)sizeof arg)
				rc |= juno_spec_set_option(spec, "bind", arg);
		}
	}
	if (sh_allowed(o, "ssh-agent") && getenv("SSH_AUTH_SOCK") &&
	    snprintf(arg, sizeof arg, "%s:%s", getenv("SSH_AUTH_SOCK"), getenv("SSH_AUTH_SOCK")) < (int)sizeof arg)
		rc |= juno_spec_set_option(spec, "bind", arg);
	if (sh_allowed(o, "display")) {
		const char *x11 = "/tmp/.X11-unix";

		if (snprintf(arg, sizeof arg, "%s:%s", x11, x11) < (int)sizeof arg)
			rc |= juno_spec_set_option(spec, "bind", arg);
		if (getenv("WAYLAND_DISPLAY")) {
			const char *wl = getenv("WAYLAND_DISPLAY");

			if (*wl != '/' && xdg &&
			    snprintf(arg, sizeof arg, "%s/%s:%s/%s", xdg, wl, xdg, wl) < (int)sizeof arg)
				rc |= juno_spec_set_option(spec, "bind", arg);
			else if (*wl == '/' &&
				 snprintf(arg, sizeof arg, "%s:%s", wl, wl) < (int)sizeof arg)
				rc |= juno_spec_set_option(spec, "bind", arg);
		}
	}
	return rc ? fail("sh", -EINVAL) : 0;
}

/* Mark the allowed sockets writable to Landlock too (a bind is never blocked by the root rule). */
static int sh_allow_landlock(juno_spec *spec, const struct sh_opts *o)
{
	const char *xdg = getenv("XDG_RUNTIME_DIR");
	int rc = 0;

	if (sh_allowed(o, "dbus")) {
		const char *addr = getenv("DBUS_SESSION_BUS_ADDRESS");

		if (addr && !strncmp(addr, "unix:path=", 10))
			rc |= juno_spec_set_option(spec, "landlock-rw", addr + 10);
		else if (xdg)
			rc |= juno_spec_set_option(spec, "landlock-rw", xdg);
	}
	if (sh_allowed(o, "ssh-agent") && getenv("SSH_AUTH_SOCK"))
		rc |= juno_spec_set_option(spec, "landlock-rw", getenv("SSH_AUTH_SOCK"));
	return rc ? fail("sh", -EINVAL) : 0;
}

/* Keep the caller's environment (PATH, LANG, TERM, EDITOR, ...) minus the session sockets
 * and juno's own variables; --clean-env keeps only the identity ones. */
static int sh_set_env(juno_spec *spec, const struct sh_opts *o, const char *home, const char *shell)
{
	extern char **environ;
	static const char *const keep_minimal[] = { "PATH", "USER", "LOGNAME", "TERM", "LANG", "LC_ALL" };
	int rc = 0;

	for (char **e = environ; e && *e; e++) {
		const char *eq = strchr(*e, '=');
		size_t name_len = eq ? (size_t)(eq - *e) : strlen(*e);
		int drop = 0, keep;

		if (!eq)
			continue;
		keep = 0;
		if (o->clean_env) {
			for (size_t i = 0; i < sizeof keep_minimal / sizeof *keep_minimal; i++) {
				if (name_len == strlen(keep_minimal[i]) && !strncmp(*e, keep_minimal[i], name_len)) {
					keep = 1;
					break;
				}
			}
			drop = !keep;
		}
		if (!drop && name_len == 4 && !strncmp(*e, "JUNO_", 5))
			drop = 1;
		if (!drop && !o->clean_env) {
			for (size_t i = 0; i < sizeof sh_session_vars / sizeof *sh_session_vars; i++) {
				if (name_len == strlen(sh_session_vars[i]) &&
				    !strncmp(*e, sh_session_vars[i], name_len))
					drop = 1;
			}
		}
		if (drop)
			continue;
		{
			char name[64];

			if (name_len >= sizeof name)
				continue;
			memcpy(name, *e, name_len);
			name[name_len] = 0;
			rc |= juno_spec_set_env(spec, name, eq + 1);
		}
	}
	if (o->chroot) {	/* a chroot shell has no caller's home to fall back to */
		rc = juno_spec_set_env(spec, "HOME", "/");
		if (rc)
			return fail("sh: env", rc);
	} else if (juno_spec_set_env(spec, "HOME", home)) {
		return fail("sh: env", -EINVAL);
	}
	rc = juno_spec_set_env(spec, "SHELL", shell);
	rc |= juno_spec_set_env(spec, "JUNO_SH", "1");
	rc |= juno_spec_set_env(spec, "JUNO_SH_CELL", juno_spec_hostname(spec) ? juno_spec_hostname(spec) : "juno-sh");
	/* what an --allow reopened is kept (it was dropped with the rest of the session vars) */
	if (sh_allowed(o, "dbus")) {
		const char *addr = getenv("DBUS_SESSION_BUS_ADDRESS");

		if (addr)
			rc |= juno_spec_set_env(spec, "DBUS_SESSION_BUS_ADDRESS", addr);
		else if (getenv("XDG_RUNTIME_DIR")) {
			char bus[4200];

			if (snprintf(bus, sizeof bus, "unix:path=%s/bus", getenv("XDG_RUNTIME_DIR")) < (int)sizeof bus)
				rc |= juno_spec_set_env(spec, "DBUS_SESSION_BUS_ADDRESS", bus);
		}
	}
	if (sh_allowed(o, "ssh-agent") && getenv("SSH_AUTH_SOCK"))
		rc |= juno_spec_set_env(spec, "SSH_AUTH_SOCK", getenv("SSH_AUTH_SOCK"));
	if (sh_allowed(o, "display")) {
		if (getenv("DISPLAY"))
			rc |= juno_spec_set_env(spec, "DISPLAY", getenv("DISPLAY"));
		if (getenv("WAYLAND_DISPLAY"))
			rc |= juno_spec_set_env(spec, "WAYLAND_DISPLAY", getenv("WAYLAND_DISPLAY"));
		if (getenv("XAUTHORITY"))
			rc |= juno_spec_set_env(spec, "XAUTHORITY", getenv("XAUTHORITY"));
	}
	/* options after the sugar win again (the shell's own, --env) */
	for (int i = 0;; i++) {
		const char *entry = juno_spec_env_at(spec, i);
		char copy[8192];
		char *eq;

		if (!entry)
			break;
		if (strlen(entry) >= sizeof copy)
			continue;
		strcpy(copy, entry);
		eq = strchr(copy, '=');
		if (!eq)
			continue;
		*eq = 0;
		rc |= juno_spec_set_env(spec, copy, eq + 1);
	}
	return rc ? -ENOMEM : 0;
}

/* A command gets the caller's cwd when it is visible inside: under the home or one of the
 * bound paths; otherwise the shell starts in the home. */
static int sh_set_cwd(juno_spec *spec, const struct sh_opts *o, const char *home)
{
	char cwd[4096];
	const char *best = home;

	if (juno_spec_cwd(spec))	/* an explicit --cwd wins */
		return 0;
	if (o->chroot)			/* like chroot: the shell starts at / */
		return juno_spec_set_cwd(spec, "/");
	if (!getcwd(cwd, sizeof cwd))
		return juno_spec_set_cwd(spec, home);
	if (strlen(home) <= strlen(cwd) && !strncmp(home, cwd, strlen(home)))
		best = cwd;
	for (int i = 0; i < o->nrw && best == home; i++) {
		if (strlen(o->rw[i]) <= strlen(cwd) && !strncmp(o->rw[i], cwd, strlen(o->rw[i])))
			best = cwd;
	}
	for (int i = 0; i < o->nro && best == home; i++) {
		if (strlen(o->ro[i]) <= strlen(cwd) && !strncmp(o->ro[i], cwd, strlen(o->ro[i])))
			best = cwd;
	}
	return juno_spec_set_cwd(spec, best);
}

/* Turn the sh options into spec keys: the home bind, the extra paths, the masks, the user,
 * Landlock, the environment and the socket opt-ins. */
static int sh_build_spec(juno_spec *spec, struct sh_opts *o, const char *home, const char *shell,
	char *upper, size_t upper_len, char *cow_parent, size_t cow_parent_len, char *const *run_opts)
{
	char arg[8400];
	int home_ro = !o->cow && sh_covers((const char *const *)o->ro, o->nro, home);
	int rc;

	if (o->chroot) {
		/* the rootfs is the whole world: no home bind, the caller's paths stay outside */
		rc = juno_spec_set_root(spec, JUNO_ROOT_DIR, o->root);
		if (rc)
			return fail("sh: --chroot", rc);
		if (o->overlay) {
			/* DIR is only the lower layer: the upper is private, so the rootfs stays
			 * untouched (upper beside it like `run --root overlay:UPPER` would) */
			if ((size_t)snprintf(upper, upper_len, "%s.upper", o->root) >= upper_len)
				return fail("sh: --overlay", -ENAMETOOLONG);
			rc = juno_spec_set_root(spec, JUNO_ROOT_OVERLAY, upper);
			if (rc)
				return fail("sh: --overlay", rc);
			if (juno_spec_set_option(spec, "layer", o->root))
				return fail("sh: --overlay", -EINVAL);
		}
	} else if (o->cow) {
		/* the upper and its work dir live beside it: a temp dir when the user gave no upper */
		if (o->cow_upper) {
			snprintf(upper, upper_len, "%s", o->cow_upper);
		} else if (o->cow_keep) {
			mkdir(o->cow_keep, 0700);
			if ((size_t)snprintf(upper, upper_len, "%s/upper", o->cow_keep) >= upper_len)
				return fail("sh: --cow-keep", -ENAMETOOLONG);
		} else {
			char parent[4096];
			const char *tmp = getenv("TMPDIR");

			snprintf(parent, sizeof parent, "%s/juno-sh-XXXXXX",
				 tmp && tmp[0] == '/' ? tmp : "/tmp");
			if (!mkdtemp(parent))
				return fail("sh: --cow", -errno);
			snprintf(cow_parent, cow_parent_len, "%s", parent);
			if ((size_t)snprintf(upper, upper_len, "%s/upper", parent) >= upper_len)
				return fail("sh: --cow", -ENAMETOOLONG);
		}
		if ((size_t)snprintf(arg, sizeof arg, "bind-cow=%s:%s:%s", o->cow, o->cow, upper) >= sizeof arg)
			return fail("sh: --cow", -ENAMETOOLONG);
		rc = juno_spec_set_option(spec, "bind-cow", arg + 9);
		if (rc)
			return fail("sh: --cow", rc);
		if (juno_spec_set_option(spec, "landlock-rw", o->cow))
			return fail("sh: landlock-rw", -EINVAL);
	} else {
		rc = snprintf(arg, sizeof arg, "%s=%s:%s", home_ro ? "bind-ro" : "bind", home, home);
		if ((size_t)rc >= sizeof arg)
			return fail("sh: home bind", -ENAMETOOLONG);
		rc = juno_spec_set_option(spec, home_ro ? "bind-ro" : "bind", arg + strlen(home_ro ? "bind-ro=" : "bind="));
		if (rc)
			return fail("sh: home bind", rc);
		if (!home_ro && juno_spec_set_option(spec, "landlock-rw", home))
			return fail("sh: landlock-rw", -EINVAL);
	}
	/* --rw paths escape --cow: they write through to the host again */
	for (int i = 0; i < o->nrw; i++) {
		if ((size_t)snprintf(arg, sizeof arg, "%s:%s", o->rw[i], o->rw[i]) >= sizeof arg)
			return fail("sh: --rw", -ENAMETOOLONG);
		rc = juno_spec_set_option(spec, "bind", arg);
		if (rc)
			return fail("sh: --rw", rc);
		if (juno_spec_set_option(spec, "landlock-rw", o->rw[i]))
			return fail("sh: landlock-rw", -EINVAL);
	}
	for (int i = 0; i < o->nro; i++) {
		if (home_ro && !strcmp(o->ro[i], home))	/* the home itself is already bound read-only */
			continue;
		if ((size_t)snprintf(arg, sizeof arg, "%s:%s", o->ro[i], o->ro[i]) >= sizeof arg)
			return fail("sh: --ro", -ENAMETOOLONG);
		rc = juno_spec_set_option(spec, "bind-ro", arg);
		if (rc)
			return fail("sh: --ro", rc);
	}
	/* the read-only world and the usual escape hatches, then Landlock locks the rest.
	 * A chroot rootfs is the whole world and the caller's own: like chroot(1), writes
	 * land in it (the rootfs itself, or the private overlay upper on top of it), and the
	 * host is not visible there to protect; /tmp is inside that world already. */
	if (o->chroot)
		rc = juno_spec_set_option(spec, "landlock-rw", "/");
	else
		rc = juno_spec_set_option(spec, "landlock-ro", "/");
	if (rc)
		return fail("sh: landlock", rc);
	if (!o->chroot && (rc = juno_spec_set_option(spec, "landlock-rw", "/tmp")))
		return fail("sh: landlock-rw", rc);
	/* --compat: host pids and a host view: host /proc and /sys read-only, net nat. When the
	 * caller named a net mode of their own, that one wins. */
	if (o->compat) {
		int user_net = 0;

		for (int i = 0; run_opts && run_opts[i]; i++) {
			if (!strcmp(run_opts[i], "--net") && run_opts[i + 1]) {
				user_net = strcmp(run_opts[i + 1], "nat");
				break;
			}
		}
		if (juno_spec_set_option(spec, "compat-pids", "yes"))
			return fail("sh: --compat", -EINVAL);
		/* the cell's /proc and /sys are the host's own (bound in when the rootfs allows
		 * them): the rules cover the view when they are there */
		if (juno_spec_set_option(spec, "landlock-ro-opt", "/proc"))
			return fail("sh: --compat", -EINVAL);
		if (juno_spec_set_option(spec, "landlock-ro-opt", "/sys"))
			return fail("sh: --compat", -EINVAL);
		if (!user_net && juno_spec_set_option(spec, "net", "nat"))
			return fail("sh: --compat", -EINVAL);
	}
	for (int i = 0; i < o->nhide; i++) {
		if ((size_t)snprintf(arg, sizeof arg, "%s", o->hide[i]) >= sizeof arg)
			return fail("sh: --hide", -ENAMETOOLONG);
		rc = juno_spec_set_option(spec, "mask-opt", arg);
		if (rc)
			return fail("sh: --hide", rc);
	}
	/* $XDG_RUNTIME_DIR masked, so the session sockets behind it are out of reach - unless an
	 * --allow reopened a socket inside it: the masks are applied last and would cover the bind */
	if (getenv("XDG_RUNTIME_DIR") && !sh_socket_under_xdg(o, getenv("XDG_RUNTIME_DIR")) &&
	    juno_spec_set_option(spec, "mask-opt", getenv("XDG_RUNTIME_DIR")))
		return fail("sh: mask", -EINVAL);
	rc = sh_allow_binds(spec, o);
	if (rc)
		return rc;
	rc = sh_allow_landlock(spec, o);
	if (rc)
		return rc;
	/* run as the caller: the single-id map gives the cell id to our uid, so files the
	 * shell creates in the binds are ours. --nesting cannot combine with a user. */
	if (o->as_root) {
		/* root inside, with the subuid range when there is one so apt and dpkg work in a
		 * rootfs built in it; only the capabilities a package manager needs survive */
		if (juno_idmap_full_available(arg, sizeof arg))
			juno_spec_set_option(spec, "idmap", "full");
		juno_spec_set_user(spec, 0, 0);
		for (size_t i = 0; i < sizeof sh_root_caps / sizeof *sh_root_caps; i++)
			juno_spec_keep_cap(spec, juno_cap_from_name(sh_root_caps[i]));
	} else if (!o->nesting) {
		char user[40];

		snprintf(user, sizeof user, "%d:%d", (int)getuid(), (int)getgid());
		rc = juno_spec_set_option(spec, "user", user);
		if (rc)
			return fail("sh: user", rc);
	}
	if (!juno_spec_hostname(spec) && juno_spec_set_hostname(spec, "juno-sh"))
		return fail("sh: hostname", -EINVAL);
	rc = sh_set_env(spec, o, home, shell);
	if (rc)
		return fail("sh: env", rc);
	rc = sh_set_cwd(spec, o, home);
	if (rc)
		return fail("sh: cwd", rc);
	return 0;
}

static int sh_usage(void)
{
	fputs("usage: juno sh [--hide PATH] [--ro PATH] [--rw PATH] [--cow PATH[:UPPER]] [--cow-keep DIR]\n"
	      "              [--allow ssh-agent|dbus|display] [--login] [--clean-env] [-c CMD]\n"
	      "              [run options] [-- cmd [args...]]\n"
	      "       juno sh --chroot DIR [--as-root] [--overlay] [--compat] [-- cmd [args...]]\n"
	      "run options: --net none|host|nat --seccomp off --tmpfs DST --spec FILE --preset P ... (--help: juno run)\n",
	      stderr);
	return EXIT_USAGE;
}

static int cmd_sh_run(int argc, char **argv, struct sh_opts *opts)
{
	struct run_args args = { .tty = 1 };
	juno_spec *spec = NULL;
	const char *home, *shell_name;
	char *rest[argc + 1];	/* the options handed to the run option parser */
	int nrest = 0;
	char shell[256];
	char upper[4200] = "", cow_parent[4200] = "";
	int command_index = argc, rc, end;

	/* the sh options are taken out; everything else goes to the run option parser */
	for (end = 0; end < argc && strcmp(argv[end], "--"); end++) {
		char *a = argv[end];
		char *value = NULL;

		if (!strcmp(a, "--login") || !strcmp(a, "-l")) {
			opts->login = 1;
			continue;
		}
		if (!strcmp(a, "--clean-env")) {
			opts->clean_env = 1;
			continue;
		}
		if (!strcmp(a, "-c")) {
			if (end + 1 >= argc || !strcmp(argv[end + 1], "--"))
				return sh_usage();
			opts->cmd = argv[++end];
			continue;
		}
		if (!strcmp(a, "--as-root") || !strcmp(a, "--overlay") || !strcmp(a, "--compat")) {
			if (!strcmp(a, "--as-root"))
				opts->as_root = 1;
			else if (!strcmp(a, "--overlay"))
				opts->overlay = 1;
			else
				opts->compat = 1;
			opts->chroot = 1;
			continue;
		}
		if (!strncmp(a, "--chroot", 8) && (!a[8] || a[8] == '='))
			value = sh_option_value(argc, argv, &end, a, 8);
		else if (!strncmp(a, "--hide", 6) && (!a[6] || a[6] == '=')) {
			value = sh_option_value(argc, argv, &end, a, 6);
		}
		else if (!strncmp(a, "--ro", 4) && (!a[4] || a[4] == '='))
			value = sh_option_value(argc, argv, &end, a, 4);
		else if (!strncmp(a, "--rw", 4) && (!a[4] || a[4] == '='))
			value = sh_option_value(argc, argv, &end, a, 4);
		else if (!strncmp(a, "--cow-keep", 10) && (!a[10] || a[10] == '='))
			value = sh_option_value(argc, argv, &end, a, 10);
		else if (!strncmp(a, "--cow", 5) && (!a[5] || a[5] == '='))
			value = sh_option_value(argc, argv, &end, a, 5);
		else if (!strncmp(a, "--allow", 7) && (!a[7] || a[7] == '='))
			value = sh_option_value(argc, argv, &end, a, 7);
		else if (!strcmp(a, "-d") || !strcmp(a, "--detach") || !strcmp(a, "-t") || !strcmp(a, "--tty") ||
			 !strcmp(a, "--name")) {
			fprintf(stderr, "juno: sh does not take %s\n", a);
			return sh_usage();
		} else if (!strcmp(a, "--dry-run")) {
			opts->dry_run = 1;
			continue;
		} else {
			/* --net, --seccomp, --tmpfs, --spec, --preset and friends stay for parse_run_options */
			if (!strcmp(a, "--nesting"))
				opts->nesting = 1;
			rest[nrest++] = argv[end];
			continue;
		}
		if (!value)
			return sh_usage();

		if (!strncmp(a, "--chroot", 8)) {	/* --chroot DIR: the rootfs to run in */
			char *abs = sh_abs_path(value);
			struct stat st;

			if (!abs)
				return fail("sh: --chroot", -ENOMEM);
			if (stat(abs, &st) < 0 || !S_ISDIR(st.st_mode)) {
				int saved = errno;

				free(abs);
				return fail("sh: --chroot", saved ? -saved : -ENOTDIR);
			}
			free(opts->root);
			opts->root = abs;
			opts->chroot = 1;
		} else if (!strncmp(a, "--hide", 6)) {	/* --hide */
			char *abs = sh_abs_path(value);
			int bad = !abs || sh_add_path(opts->hide, &opts->nhide, abs);

			free(abs);
			if (bad)
				return fail("sh: --hide", bad < 0 ? -ENOMEM : -EINVAL);
		} else if (!strncmp(a, "--rw", 4)) {	/* --rw */
			char *abs = sh_abs_path(value);
			int bad = !abs || sh_add_path(opts->rw, &opts->nrw, abs);

			free(abs);
			if (bad)
				return fail("sh: --rw", bad < 0 ? -ENOMEM : -EINVAL);
		} else if (!strncmp(a, "--ro", 4)) {	/* --ro */
			char *abs = sh_abs_path(value);
			int bad = !abs || sh_add_path(opts->ro, &opts->nro, abs);

			free(abs);
			if (bad)
				return fail("sh: --ro", bad < 0 ? -ENOMEM : -EINVAL);
		} else if (!strncmp(a, "--cow-keep", 10)) {	/* --cow-keep */
			free(opts->cow_keep);
			opts->cow_keep = sh_abs_path(value);
			if (!opts->cow_keep)
				return fail("sh: --cow-keep", -EINVAL);
		} else if (!strncmp(a, "--cow", 5)) {	/* --cow PATH[:UPPER] */
			char *colon = strchr(value, ':');

			free(opts->cow);
			opts->cow = colon ? strndup(value, colon - value) : sh_abs_path(value);
			if (!opts->cow)
				return fail("sh: --cow", -ENOMEM);
			free(opts->cow_upper);
			opts->cow_upper = colon ? strdup(colon + 1) : NULL;
		} else {	/* --allow WHAT */
			if (strcmp(value, "ssh-agent") && strcmp(value, "dbus") && strcmp(value, "display"))
				return sh_usage();
			if (opts->nallow >= 4)
				return fail("sh: --allow", -ENOSPC);
			for (int k = 0; k < opts->nallow; k++) {
				if (!strcmp(opts->allow[k], value))
					goto allowed;
			}
			warn_allow(value);
			opts->allow[opts->nallow++] = strdup(value);
		}
allowed:
		;
	}
	command_index = end;	/* where "--" sits (or argc) */

	if (opts->chroot && !opts->root)
		return sh_usage();
	if (!opts->chroot && (opts->as_root || opts->overlay || opts->compat)) {
		fprintf(stderr, "juno: %s needs --chroot DIR\n",
			opts->as_root ? "--as-root" : opts->overlay ? "--overlay" : "--compat");
		return sh_usage();
	}
	if (opts->chroot) {
		if (opts->cow || opts->nallow || opts->nrw || opts->nro || opts->nhide || opts->login || opts->clean_env) {
			fputs("juno: --chroot takes no --cow, --allow, --ro, --rw, --hide, --login or --clean-env: "
			      "the rootfs is the whole world\n", stderr);
			return sh_usage();
		}
		if (opts->overlay && opts->as_root) {
			fputs("juno: --overlay keeps the rootfs untouched, so it does not combine with --as-root\n",
			      stderr);
			return sh_usage();
		}
	}

	rc = sh_read_conf(opts);
	if (rc)
		return EXIT_FAILED;
	home = sh_home();
	if (!home && !opts->chroot) {
		fputs("juno: sh: cannot determine the home directory\n", stderr);
		return EXIT_FAILED;
	}
	if (home && strpbrk(home, ",:")) {
		fprintf(stderr, "juno: sh: $HOME holds a ',' or ':' (%s)\n", home);
		return EXIT_FAILED;
	}
	shell_name = getenv("SHELL");
	if (!shell_name || !*shell_name || shell_name[0] != '/')
		shell_name = access("/bin/bash", X_OK) == 0 ? "/bin/bash" : "/bin/sh";
	snprintf(shell, sizeof shell, "%s", shell_name);

	rc = load_base_spec(nrest, rest, &spec);
	if (rc)
		return rc;
	rc = juno_spec_apply_preset(spec, "host-shell");
	if (rc)
		return fail("preset", rc);
	rc = apply_presets(nrest, rest, spec);
	if (rc)
		return rc;
	{
		int rest_command_index;	/* where "--" sits inside rest, if it does */

		rc = parse_run_options(nrest, rest, spec, &args, &rest_command_index);
		if (rc)
			return rc;
		/* rest holds no "--": either there was none (rest_command_index == nrest, command_index
		 * is argc already) or our loop broke on it, so the command starts after `end` */
		if (rest_command_index < nrest)
			command_index = end;
	}

	rc = sh_build_spec(spec, opts, home ? home : "/", shell, upper, sizeof upper, cow_parent, sizeof cow_parent,
		rest);
	if (rc)
		return rc;

	if (command_index + 1 < argc) {
		rc = juno_spec_set_argv(spec, argv + command_index + 1);
		if (rc)
			return fail("argv", rc);
	} else if (opts->cmd) {
		char *shell_argv[4] = { shell, "-c", (char *)opts->cmd, NULL };

		rc = juno_spec_set_argv(spec, shell_argv);
		if (rc)
			return fail("argv", rc);
	} else if (opts->chroot) {
		char *shell_argv[2];
		int n = 0;

		shell_argv[n++] = shell;
		shell_argv[n] = NULL;	/* $SHELL -i, like a bare chroot DIR */
		rc = juno_spec_set_argv(spec, shell_argv);
		if (rc)
			return fail("argv", rc);
	} else {
		char *shell_argv[3];
		int n = 0;

		shell_argv[n++] = shell;
		if (opts->login)
			shell_argv[n++] = "-l";
		shell_argv[n++] = "-i";
		shell_argv[n] = NULL;
		rc = juno_spec_set_argv(spec, shell_argv);
		if (rc)
			return fail("argv", rc);
	}
	/* the pty lives in the cell's own /dev: a chroot rootfs that cannot provide one (no
	 * /dev and no permission to make one) keeps the caller's stdio, like `chroot DIR cmd` */
	{
		int tty = 1;

		if (opts->chroot && !opts->overlay) {
			char devpath[4300];

			if ((size_t)snprintf(devpath, sizeof devpath, "%s/dev", opts->root) < sizeof devpath)
				tty = access(devpath, F_OK) == 0 || access(opts->root, W_OK) == 0;
		}
		juno_spec_set_tty(spec, tty);
	}

	if (opts->dry_run) {
		/* ns has none; the qemu dry run prints the boot command lines instead (the sugar
		 * keys that the qemu backend refuses are dropped for the print) */
		juno_spec_clear_masks(spec);
		juno_spec_uncow(spec);
		juno_spec_clear_landlock(spec);
		juno_spec_clear_user(spec);
		juno_spec_clear_init_dumpable(spec);
		juno_spec_clear_limits(spec);
		juno_spec_set_nesting(spec, 0);
		juno_spec_set_idmap_full(spec, 0);
		juno_spec_clear_keepcaps(spec);	/* the root caps are guest capabilities, not ns keys */
		juno_spec_set_seccomp(spec, JUNO_SECCOMP_DEFAULT);
		if (juno_spec_net(spec) == JUNO_NET_HOST || juno_spec_net(spec) == JUNO_NET_SHARED)
			juno_spec_set_net(spec, JUNO_NET_NONE, NULL);
		if (!strcmp(juno_spec_backend(spec), "ns")) {
			juno_spec_set_option(spec, "landlock-ro-opt", "/nonexistent");
			juno_spec_set_option(spec, "landlock-rw-opt", "/nonexistent");
		}
		rc = juno_dry_run(spec, stdout);
		juno_spec_free(spec);
		return rc ? fail("dry-run", rc) : 0;
	}

	rc = run_foreground(spec, &args);	/* run_foreground frees the spec */
	if (opts->cow)
		rc = sh_cow_exit(opts, upper, cow_parent, rc);
	return rc;
}

static int cmd_sh(int argc, char **argv)
{
	struct sh_opts opts = { 0 };
	int rc = cmd_sh_run(argc, argv, &opts);

	for (int i = 0; i < opts.nhide; i++)
		free(opts.hide[i]);
	for (int i = 0; i < opts.nro; i++)
		free(opts.ro[i]);
	for (int i = 0; i < opts.nrw; i++)
		free(opts.rw[i]);
	for (int i = 0; i < opts.nallow; i++)
		free(opts.allow[i]);
	free(opts.cow);
	free(opts.cow_upper);
	free(opts.cow_keep);
	free(opts.root);
	return rc;
}

/* --- juno tmux: every pane a juno sh ------------------------------------- */

static int tmx_grow(char **buf, size_t *len, size_t *cap, size_t need)
{
	size_t ncap = *cap ? *cap : 256;
	char *g;

	while (ncap < *len + need)
		ncap *= 2;
	g = realloc(*buf, ncap);
	if (!g)
		return -ENOMEM;
	*buf = g;
	*cap = ncap;
	return 0;
}

/* append s, single-quoted for /bin/sh */
static int tmx_quote(char **buf, size_t *len, size_t *cap, const char *s)
{
	size_t need = strlen(s) * 4 + 3;
	char *p;

	if (tmx_grow(buf, len, cap, need))
		return -ENOMEM;
	p = *buf + *len;
	*p++ = '\'';
	for (const unsigned char *q = (const unsigned char *)s; *q; q++) {
		if (*q == '\'') {
			memcpy(p, "'\\''", 4);
			p += 4;
		} else
			*p++ = (char)*q;
	}
	*p++ = '\'';
	*p = 0;
	*len = p - *buf;
	return 0;
}

/* append s verbatim */
static int tmx_cat(char **buf, size_t *len, size_t *cap, const char *s)
{
	size_t need = strlen(s) + 1;

	if (tmx_grow(buf, len, cap, need))
		return -ENOMEM;
	memcpy(*buf + *len, s, need);
	*len += need - 1;
	return 0;
}

/* the first executable tmux in PATH, or NULL (no PATH at all = not found) */
static const char *tmx_find(char *out, size_t outsz)
{
	const char *path = getenv("PATH");

	if (!path)
		return NULL;
	while (*path) {
		const char *end = strchr(path, ':');
		size_t n = end ? (size_t)(end - path) : strlen(path);
		struct stat st;

		if ((n ? n + 6 : 7) <= outsz) {
			if (n) {
				memcpy(out, path, n);
				memcpy(out + n, "/tmux", 6);
			} else
				memcpy(out, "./tmux", 7);
			if (stat(out, &st) == 0 && S_ISREG(st.st_mode) && access(out, X_OK) == 0)
				return out;
		}
		if (!end)
			break;
		path = end + 1;
	}
	return NULL;
}

/* walk tmux's leading client options; note a socket (-L/-S) or config (-f) of the user's */
static int tmx_client_opts(char **args, int n, int *has_sock, int *has_file)
{
	int i = 0;

	while (i < n && args[i][0] == '-') {
		const char *t = args[i];
		int takes = 0;

		if (t[1] == '\0')	/* "-" is an operand */
			break;
		for (const char *p = t + 1; *p; p++) {
			if (!strchr("cfLST", *p))
				continue;	/* flag letters */
			if (p[1] == '\0')
				takes = 1;	/* the value is the next argument */
			if (*p == 'f')
				*has_file = 1;
			else if (*p == 'L' || *p == 'S')
				*has_sock = 1;
			break;	/* the value ends the cluster */
		}
		i += 1 + takes;
	}
	return i;
}

/* JUNO_TMUX_PRINT=1: the exec line, shell-quoted, on stdout */
static void tmx_print(char **v)
{
	size_t len = 0, cap = 0;
	char *line = NULL;

	for (int i = 0; v[i]; i++) {
		if (i)
			tmx_cat(&line, &len, &cap, " ");
		tmx_quote(&line, &len, &cap, v[i]);
	}
	puts(line ? line : "");
	free(line);
}

/* juno tmux [juno sh options] [--one-cell] [-- tmux args]: exec tmux on socket -L juno
 * with default-command rebuilt from the options; --one-cell runs tmux inside one juno sh */
static int cmd_tmux(int argc, char **argv)
{
	char tmuxbin[4096], exe[4096];
	char *v[2 * argc + 16];
	char *sh_args[argc + 1];
	char *fallback[] = { "new-session" };
	char *dcmd = NULL;
	size_t dlen = 0, dcap = 0;
	char **targv = fallback;
	int targc = 1, nsh = 0, one_cell = 0, has_sock = 0, has_file = 0, k = 0, boundary, rc;
	ssize_t n;

	for (int i = 0; i < argc; i++) {
		if (!strcmp(argv[i], "--")) {
			targv = argv + i + 1;
			targc = argc - i - 1;
			break;
		}
		if (!strcmp(argv[i], "--one-cell"))
			one_cell = 1;
		else
			sh_args[nsh++] = argv[i];
	}
	if (targc == 0) {
		targv = fallback;
		targc = 1;
	}
	if (!tmx_find(tmuxbin, sizeof tmuxbin)) {
		fputs("juno: tmux not found in PATH\n", stderr);
		return 127;
	}
	n = readlink("/proc/self/exe", exe, sizeof exe - 1);
	if (n <= 0)
		return fail("tmux", errno ? -errno : -EIO);
	exe[n] = '\0';
	boundary = tmx_client_opts(targv, targc, &has_sock, &has_file);
	if (boundary > targc)	/* a trailing bare value option: clamp to the args */
		boundary = targc;

	if (one_cell) {
		v[k++] = exe;
		v[k++] = "sh";
		for (int i = 0; i < nsh; i++)
			v[k++] = sh_args[i];
		v[k++] = "--";
		v[k++] = tmuxbin;
	} else {
		/* the default-command: '<exe>' sh '<opt>'..., tmux runs it through a shell */
		if (tmx_quote(&dcmd, &dlen, &dcap, exe) || tmx_cat(&dcmd, &dlen, &dcap, " sh"))
			return fail("tmux", -ENOMEM);
		for (int i = 0; i < nsh; i++) {
			if (tmx_cat(&dcmd, &dlen, &dcap, " ") ||
			    tmx_quote(&dcmd, &dlen, &dcap, sh_args[i]))
				return fail("tmux", -ENOMEM);
		}
		v[k++] = tmuxbin;
	}
	if (!has_sock) {
		v[k++] = "-L";
		v[k++] = "juno";
	}
	if (!has_file) {
		v[k++] = "-f";
		v[k++] = "/dev/null";
	}
	for (int i = 0; i < boundary; i++)
		v[k++] = targv[i];
	if (!one_cell) {	/* set before the user's command; start-server brings the server up */
		v[k++] = "start-server";
		v[k++] = ";";
		v[k++] = "set-option";
		v[k++] = "-g";
		v[k++] = "default-command";
		v[k++] = dcmd;
		v[k++] = ";";
	}
	for (int i = boundary; i < targc; i++)
		v[k++] = targv[i];
	v[k] = NULL;

	if (getenv("JUNO_TMUX_PRINT")) {
		tmx_print(v);
		free(dcmd);
		return 0;
	}
	execvp(v[0], v);
	rc = errno;
	free(dcmd);
	if (rc == ENOENT) {
		fputs("juno: tmux not found in PATH\n", stderr);
		return 127;
	}
	fprintf(stderr, "juno: tmux: %s\n", strerror(rc));
	return EXIT_FAILED;
}

/* --- the copy-on-write exit flow ----------------------------------------- */

enum { SH_ADDED = 1, SH_CHANGED, SH_DELETED, SH_OPAQUE };

struct sh_change {
	char *rel;
	int kind;
};

struct sh_changes {
	struct sh_change *list;
	int n;
};

static void sh_changes_free(struct sh_changes *c)
{
	for (int i = 0; i < c->n; i++)
		free(c->list[i].rel);
	free(c->list);
	memset(c, 0, sizeof *c);
}

static int sh_change_add(struct sh_changes *c, const char *rel, int kind)
{
	struct sh_change *grown = realloc(c->list, sizeof *grown * (c->n + 1));

	if (!grown)
		return -ENOMEM;
	c->list = grown;
	c->list[c->n].rel = strdup(rel);
	if (!c->list[c->n].rel)
		return -ENOMEM;
	c->list[c->n].kind = kind;
	c->n++;
	return 0;
}

/* kind of the upper entry against the lower one; lower_fd may be -1 when the lower has none */
static int sh_compare_entry(struct dirent *entry, int upper_fd, int lower_fd)
{
	struct stat us, ls;

	if (fstatat(upper_fd, entry->d_name, &us, AT_SYMLINK_NOFOLLOW) < 0)
		return -errno;
	if (S_ISCHR(us.st_mode) && !us.st_rdev)
		return SH_DELETED;	/* an overlayfs whiteout */
	if (lower_fd < 0)
		return SH_ADDED;	/* the lower has no such directory at all */
	if (fstatat(lower_fd, entry->d_name, &ls, AT_SYMLINK_NOFOLLOW) < 0) {
		if (errno == ENOENT)
			return SH_ADDED;
		return -errno;
	}
	if (((us.st_mode ^ ls.st_mode) & S_IFMT))
		return SH_CHANGED;
	if (S_ISDIR(us.st_mode))
		return 0;	/* both dirs: compared by the walk */
	if (S_ISLNK(us.st_mode)) {
		char ut[4096], lt[4096];
		ssize_t un = readlinkat(upper_fd, entry->d_name, ut, sizeof ut - 1);
		ssize_t ln = lower_fd >= 0 ? readlinkat(lower_fd, entry->d_name, lt, sizeof lt - 1) : -1;

		if (un < 0 || ln < 0)
			return SH_CHANGED;
		ut[un] = lt[ln < 0 ? 0 : ln] = 0;
		return un == ln && !memcmp(ut, lt, un) ? 0 : SH_CHANGED;
	}
	if (S_ISREG(us.st_mode)) {
		if (us.st_size != ls.st_size || us.st_mtime != ls.st_mtime)
			return SH_CHANGED;
		return 0;
	}
	return 0;	/* devices, fifos, sockets: left alone */
}

/* opaque = y in user.overlay.opaque: the upper dir replaces the lower one */
static int sh_is_opaque(int dir_fd)
{
	char value[4];
	ssize_t got = fgetxattr(dir_fd, "user.overlay.opaque", value, sizeof value - 1);

	return got > 0 && (got == 1 ? value[0] == 'y' : !strncmp(value, "y\0", 2));
}

/* Walk the upper against the lower: added, changed, deleted, opaque replaces. */
static int sh_collect(int upper_fd, int lower_fd, const char *prefix, struct sh_changes *c)
{
	DIR *dir = fdopendir(dup(upper_fd));
	struct dirent *entry;
	int rc = 0;

	if (!dir)
		return -errno;
	for (;;) {
		char rel[4096];
		int kind;

		errno = 0;
		entry = readdir(dir);
		if (!entry)
			break;

		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
			continue;
		if (prefix && *prefix)
			snprintf(rel, sizeof rel, "%s/%s", prefix, entry->d_name);
		else
			snprintf(rel, sizeof rel, "%s", entry->d_name);
		kind = sh_compare_entry(entry, upper_fd, lower_fd);
		if (kind < 0) {
			rc = kind;
			break;
		}
		if (kind) {
			rc = sh_change_add(c, rel, kind);
			if (rc)
				break;
		}
		{
			struct stat us;
			int udir = 0;

			if (fstatat(upper_fd, entry->d_name, &us, AT_SYMLINK_NOFOLLOW) < 0) {
				rc = -errno;
				break;
			}
			if (!S_ISDIR(us.st_mode))
				continue;
			{
				int u = openat(upper_fd, entry->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
				int l = lower_fd >= 0 ? openat(lower_fd, entry->d_name,
							      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;

				udir = 1;
				if (u < 0 || (l < 0 && lower_fd >= 0 && errno != ENOENT && errno != ENOTDIR)) {
					rc = -errno;
					if (u >= 0)
						close(u);
					break;
				}
				if (sh_is_opaque(u) && l >= 0) {
					/* every lower child not shadowed by the upper dir is deleted */
					DIR *ld = fdopendir(dup(l));
					struct dirent *le;

					if (ld) {
						errno = 0;
						while ((le = readdir(ld))) {
							char lrel[4352];
							struct stat ust;

							if (!strcmp(le->d_name, ".") || !strcmp(le->d_name, ".."))
								continue;
							snprintf(lrel, sizeof lrel, "%s/%s", rel, le->d_name);
							if (fstatat(u, le->d_name, &ust, AT_SYMLINK_NOFOLLOW) < 0 &&
							    errno == ENOENT) {
								rc = sh_change_add(c, lrel, SH_DELETED);
								if (rc)
									break;
							}
						}
						if (!rc && errno)
							rc = -errno;
						closedir(ld);
						if (rc)
							break;
					}
				}
				if (!rc)
					rc = sh_collect(u, l, rel, c);
				if (u >= 0)
					close(u);
				if (l >= 0)
					close(l);
				if (rc)
					break;
				(void)udir;
			}
		}
	}
	if (!rc && errno)
		rc = -errno;
	closedir(dir);
	return rc;
}

/* Open rel below dir_fd for writing, creating the missing directories. A symlink in the
 * path makes the whole change skipped: nothing may be written through one. */
static int sh_open_for_write(int root_fd, const char *rel, int *skip)
{
	char copy[4096];
	char *pos = copy;
	int cur = dup(root_fd);

	*skip = 0;
	if (cur < 0)
		return -errno;
	if ((size_t)snprintf(copy, sizeof copy, "%s", rel) >= sizeof copy) {
		close(cur);
		return -ENAMETOOLONG;
	}
	for (;;) {
		char *slash = strchr(pos, '/');
		struct stat st;
		int fd, saved;

		if (slash)
			*slash = 0;
		fd = openat(cur, pos, O_PATH | O_NOFOLLOW | O_CLOEXEC);
		saved = errno;
		if (fd < 0 && (saved == ENOENT || saved == ENOTDIR)) {
			if (mkdirat(cur, pos, 0755) < 0 && errno != EEXIST) {
				close(cur);
				return -errno;
			}
			fd = openat(cur, pos, O_PATH | O_NOFOLLOW | O_CLOEXEC);
			saved = errno;
		}
		close(cur);
		if (fd < 0)
			return -(saved ? saved : ENOENT);
		if (fstat(fd, &st) < 0 || S_ISLNK(st.st_mode)) {
			close(fd);
			*skip = 1;
			return -ELOOP;
		}
		cur = fd;
		if (!slash)
			break;
		pos = slash + 1;
	}
	return cur;
}

/* recursive remove below dir_fd that never follows a symlink out of the tree */
static int sh_rm_tree_fd(int dir_fd)
{
	DIR *dir = fdopendir(dup(dir_fd));
	struct dirent *entry;
	int rc = 0;

	if (!dir)
		return -errno;
	for (;;) {
		struct stat st;

		errno = 0;
		entry = readdir(dir);
		if (!entry)
			break;

		if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
			continue;
		if (fstatat(dir_fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) < 0) {
			rc = -errno;
			break;
		}
		if (S_ISDIR(st.st_mode)) {
			int sub = openat(dir_fd, entry->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
			struct stat before = st;

			if (sub < 0) {
				rc = -errno;
				break;
			}
			rc = sh_rm_tree_fd(sub);
			close(sub);
			if (rc)
				break;
			if (unlinkat(dir_fd, entry->d_name, AT_REMOVEDIR) < 0) {
				rc = -errno;
				break;
			}
			(void)before;
		} else if (unlinkat(dir_fd, entry->d_name, 0) < 0) {
			rc = -errno;
			break;
		}
	}
	if (!rc && errno)
		rc = -errno;
	closedir(dir);
	return rc;
}

/* openat rel under root_fd read-only (the walk reads it), refusing a symlink in the path */
static int sh_open_read_dir(int root_fd, const char *rel, int *skip)
{
	char copy[4096];
	char *pos = copy;
	int cur = dup(root_fd);

	*skip = 0;
	if (cur < 0)
		return -errno;
	if ((size_t)snprintf(copy, sizeof copy, "%s", rel) >= sizeof copy) {
		close(cur);
		return -ENAMETOOLONG;
	}
	for (;;) {
		char *slash = strchr(pos, '/');
		struct stat st;
		int fd, saved;

		if (slash)
			*slash = 0;
		fd = openat(cur, pos, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		saved = errno;
		close(cur);
		if (fd < 0)
			return -(saved ? saved : ENOENT);
		if (fstat(fd, &st) < 0 || S_ISLNK(st.st_mode)) {
			close(fd);
			*skip = 1;
			return -ELOOP;
		}
		cur = fd;
		if (!slash)
			break;
		pos = slash + 1;
	}
	return cur;
}
/* recursive remove below root_fd/rel; rel must have been walked without a symlink */
static int sh_rm_tree(int root_fd, const char *rel, int *skip)
{
	struct stat st;
	int fd = sh_open_read_dir(root_fd, rel, skip);
	int rc;

	if (fd < 0)
		return fd;
	if (fstat(fd, &st) < 0) {
		rc = -errno;
		close(fd);
		return rc;
	}
	if (!S_ISDIR(st.st_mode)) {	/* a plain file (or symlink/fifo): unlink it */
		char copy[4096];
		char *slash, *name;
		int parent, saved;

		close(fd);
		if ((size_t)snprintf(copy, sizeof copy, "%s", rel) >= sizeof copy)
			return -ENAMETOOLONG;
		slash = strrchr(copy, '/');
		name = slash ? slash + 1 : copy;
		if (slash)
			*slash = 0;
		parent = slash ? sh_open_for_write(root_fd, copy, skip) : dup(root_fd);
		if (parent < 0)
			return parent;
		rc = unlinkat(parent, name, 0);
		saved = errno;
		close(parent);
		return rc < 0 ? -saved : 0;
	}
	rc = sh_rm_tree_fd(fd);
	close(fd);
	return rc;
}

/* Copy one regular file from the upper to the host tree, mode and times kept. */
static int sh_copy_file(int upper_fd, const char *rel, int dst_fd, const char *name, const struct stat *st)
{
	char buf[65536];
	struct timespec times[2];
	int in = openat(upper_fd, rel, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	int out, rc = 0;
	ssize_t got;

	if (in < 0)
		return -errno;
	out = openat(dst_fd, name, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
		     st->st_mode & 07777);
	if (out < 0) {
		int saved = errno;

		close(in);
		return -saved;
	}
	while ((got = read(in, buf, sizeof buf)) > 0) {
		ssize_t put = 0;

		while (put < got) {
			ssize_t n = write(out, buf + put, got - put);

			if (n < 0) {
				rc = -errno;
				break;
			}
			put += n;
		}
		if (rc)
			break;
	}
	if (got < 0 && !rc)
		rc = -errno;
	if (!rc && fchmod(out, st->st_mode & 07777) < 0)
		rc = -errno;
	times[0] = st->st_atim;
	times[1] = st->st_mtim;
	if (!rc && futimens(out, times) < 0)
		rc = -errno;
	close(out);
	close(in);
	return rc;
}

/* Put one entry of the upper into the host tree; *skip marks "left alone" (a symlink in the way). */
static int sh_apply_entry(int upper_fd, int lower_fd, const char *rel, int kind, int root_fd, int *skip)
{
	char copy[4096];
	char *slash, *name;
	struct stat st;
	int parent, rc = 0;

	*skip = 0;
	if ((size_t)snprintf(copy, sizeof copy, "%s", rel) >= sizeof copy)
		return -ENAMETOOLONG;
	slash = strrchr(copy, '/');
	name = slash ? slash + 1 : copy;
	if (slash)
		*slash = 0;
	if (fstatat(upper_fd, rel, &st, AT_SYMLINK_NOFOLLOW) < 0)
		return -errno;
	if (S_ISCHR(st.st_mode) && !st.st_rdev) {	/* whiteout: remove the host path */
		int rc = sh_rm_tree(root_fd, rel, skip);

		return rc == -ENOENT ? 0 : rc;	/* nothing to remove is fine */
	}
	/* the parent, created when missing (rel without its last component) */
	if (slash) {
		parent = sh_open_for_write(root_fd, copy, skip);
		if (parent < 0)
			return parent;
	} else {
		parent = dup(root_fd);
		if (parent < 0)
			return -errno;
	}
	if (S_ISDIR(st.st_mode)) {
		struct stat old;

		/* a lower file (or symlink) where the upper has a directory: replace it */
		if (fstatat(parent, name, &old, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISDIR(old.st_mode))
			unlinkat(parent, name, 0);
		if (mkdirat(parent, name, st.st_mode & 07777) < 0 && errno != EEXIST) {
			rc = -errno;
			goto out;
		}
	} else if (S_ISLNK(st.st_mode)) {
		char target[4096];
		ssize_t n = readlinkat(upper_fd, rel, target, sizeof target - 1);

		if (n < 0) {
			rc = -errno;
			goto out;
		}
		target[n] = 0;
		unlinkat(parent, name, 0);
		if (symlinkat(target, parent, name) < 0)
			rc = -errno;
	} else if (S_ISREG(st.st_mode)) {
		rc = sh_copy_file(upper_fd, rel, parent, name, &st);
	} else if (S_ISFIFO(st.st_mode)) {
		unlinkat(parent, name, 0);
		if (mkfifoat(parent, name, st.st_mode & 07777) < 0)
			rc = -errno;
	} else {
		fputs("juno: cow: skipped a device or socket: ", stderr);
		fputs(rel, stderr);
		putchar('\n');
	}
	/* when the upper entry replaced a lower dir, the old tree has to go */
	if (!rc && kind == SH_CHANGED && lower_fd >= 0) {
		struct stat ls;

		if (fstatat(lower_fd, rel, &ls, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(ls.st_mode) &&
		    !S_ISDIR(st.st_mode)) {
			int skip2;

			sh_rm_tree(root_fd, rel, &skip2);
		}
	}
out:
	close(parent);
	return rc;
}

/* Ask on the terminal (or on stdin when there is none): y keeps, d shows a diff, the rest drops. */
static int sh_cow_ask(struct sh_changes *c, const char *lower, const char *upper)
{
	char line[32];

	(void)c;
	FILE *in = stdin;

	for (;;) {
		/* a script pipes the answer into us; a user at a terminal has it on /dev/tty,
		 * which the tty relay of the cell does not consume */
		if (isatty(0)) {
			FILE *tty = fopen("/dev/tty", "r");

			if (tty)
				in = tty;
		}
		fputs("keep changes? [y/N/d(iff)] ", stderr);
		fflush(stderr);
		if (!fgets(line, sizeof line, in)) {
			if (in != stdin)
				fclose(in);
			return 0;
		}
		if (in != stdin)
			fclose(in);
		line[strcspn(line, "\n")] = 0;
		if (!strcmp(line, "y") || !strcmp(line, "Y") || !strcmp(line, "yes"))
			return 1;
		if (!strcmp(line, "d") || !strcmp(line, "diff")) {
			pid_t pid = fork();

			if (!pid) {
				execlp("diff", "diff", "-ru", "--", lower, upper, (char *)NULL);
				fputs("juno: diff is not installed\n", stderr);
				_exit(127);
			}
			if (pid > 0) {
				int st;

				waitpid(pid, &st, 0);
				if (WIFEXITED(st) && WEXITSTATUS(st) == 127)
					return 0;
				continue;	/* ask again */
			}
			return 0;
		}
		return 0;	/* n, N, an empty line: discard */
	}
}

/* After the shell: report the changes, keep or drop them, drop the temp layer. */
static int sh_cow_exit(struct sh_opts *o, const char *upper, const char *cow_parent, int rc)
{
	char work[4400];
	struct sh_changes c = { 0 };
	int upper_fd, lower_fd, err;
	int added = 0, changed = 0, deleted = 0;

	snprintf(work, sizeof work, "%s.work", upper);
	if (!cow_parent || !*cow_parent) {	/* an upper the user chose: report where the layer is */
		if (rc == 0)
			printf("juno: --cow layer kept in %s\n", upper);
		return rc;
	}
	upper_fd = open(upper, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	lower_fd = open(o->cow, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (upper_fd < 0 && errno == ENOENT)
		return rc;	/* nothing was written: the layer is empty */
	if (upper_fd < 0 || lower_fd < 0) {
		err = errno;
		close(upper_fd);
		close(lower_fd);
		fprintf(stderr, "juno: cow: %s\n", strerror(err));
		return rc ? rc : EXIT_FAILED;
	}
	err = sh_collect(upper_fd, lower_fd, "", &c);
	close(upper_fd);
	close(lower_fd);
	if (err) {
		fprintf(stderr, "juno: cow: %s\n", strerror(-err));
		sh_changes_free(&c);
		return rc ? rc : EXIT_FAILED;
	}
	if (!c.n)
		goto done;
	for (int i = 0; i < c.n; i++) {
		if (c.list[i].kind == SH_ADDED)
			added++;
		else if (c.list[i].kind == SH_CHANGED)
			changed++;
		else
			deleted++;
	}
	printf("juno: --cow summary: %d added, %d changed, %d deleted\n", added, changed, deleted);
	for (int i = 0; i < c.n; i++) {
		/* the paths are shown under the cow path itself: the layer holds /new for PATH/new */
		if (c.list[i].kind == SH_ADDED)
			printf("added:   /%s\n", c.list[i].rel);
		else if (c.list[i].kind == SH_CHANGED)
			printf("changed: /%s\n", c.list[i].rel);
		else
			printf("deleted: /%s\n", c.list[i].rel);
	}
	if (sh_cow_ask(&c, o->cow, upper)) {
		lower_fd = open(o->cow, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		upper_fd = open(upper, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (lower_fd < 0 || upper_fd < 0)
			fprintf(stderr, "juno: cow: cannot apply: %s\n", strerror(errno));
		for (int i = 0; upper_fd >= 0 && lower_fd >= 0 && i < c.n; i++) {
			int skip, err2 = sh_apply_entry(upper_fd, lower_fd, c.list[i].rel, c.list[i].kind,
							lower_fd, &skip);

			if (err2 || skip)
				fprintf(stderr, "juno: cow: %s %s: %s\n", skip ? "skipped" : "failed",
					c.list[i].rel, strerror(-err2));
		}
		if (upper_fd >= 0)
			close(upper_fd);
		if (lower_fd >= 0)
			close(lower_fd);
	}
done:
	sh_changes_free(&c);
	/* the temp layer goes either way (its work dir was already taken by the release) */
	if (juno_rmtree(work))
		fprintf(stderr, "juno: cow: work dir left in %s\n", work);
	if (juno_rmtree(upper))
		fprintf(stderr, "juno: cow: upper left in %s\n", upper);
	rmdir(cow_parent);
	return rc;
}

static void print_name_tag(const char *name, const char *tag, const char *tail)
{
	fputs("{\"ok\":true,\"name\":", stdout);
	json_str(stdout, name);
	fputs(",\"tag\":", stdout);
	json_str(stdout, tag);
	printf("%s}\n", tail);
}

static int cmd_snapshot(int argc, char **argv)
{
	uint64_t size = 0;
	char tail[48];
	int rc;

	if (argc != 4)
		return usage();
	rc = juno_snapshot(argv[2], argv[3], &size);
	if (rc)
		return fail("snapshot", rc);
	if (json_mode) {
		snprintf(tail, sizeof tail, ",\"size\":%llu", (unsigned long long)size);
		print_name_tag(argv[2], argv[3], tail);
	} else {
		printf("snapshot %s of %s: %llu bytes\n", argv[3], argv[2], (unsigned long long)size);
	}
	return 0;
}

static void print_snapshot(const struct juno_snapshot_info *info, void *userdata)
{
	int *count = userdata;
	time_t when = (time_t)info->created;
	struct tm tm;
	char stamp[32];

	gmtime_r(&when, &tm);
	strftime(stamp, sizeof stamp, "%Y-%m-%dT%H:%M:%SZ", &tm);
	if (json_mode) {
		fputs((*count)++ ? "," : "", stdout);
		fputs("{\"tag\":", stdout);
		json_str(stdout, info->tag);
		printf(",\"created\":%lld,\"size\":%llu,\"spec_hash\":\"%s\",\"include\":[", (long long)info->created,
		       (unsigned long long)info->size, info->spec_hash);
		for (int i = 0; i < info->ninclude; i++) {
			fputs(i ? "," : "", stdout);
			json_str(stdout, info->include[i]);
		}
		fputs("]}", stdout);
		return;
	}
	printf("%-24s %-21s %-14llu", info->tag, stamp, (unsigned long long)info->size);
	for (int i = 0; i < info->ninclude; i++)
		printf("%s%s", i ? "," : " ", info->include[i]);
	putchar('\n');
}

static void no_snapshot(const struct juno_snapshot_info *info, void *userdata)
{
	(void)info;
	(void)userdata;
}

static int cmd_snapshots(int argc, char **argv)
{
	int count = 0, rc;

	if (argc != 3)
		return usage();
	rc = juno_snapshot_list(argv[2], no_snapshot, NULL);	/* the cell must exist before anything is printed */
	if (rc)
		return fail("snapshots", rc);
	if (json_mode)
		fputs("{\"ok\":true,\"snapshots\":[", stdout);
	else
		printf("%-24s %-21s %-14s %s\n", "TAG", "CREATED", "SIZE", "INCLUDE");
	rc = juno_snapshot_list(argv[2], print_snapshot, &count);
	if (json_mode)
		puts("]}");
	return rc ? 1 : 0;
}

static int cmd_snapshot_rm(int argc, char **argv)
{
	int rc;

	if (argc != 4)
		return usage();
	rc = juno_snapshot_remove(argv[2], argv[3]);
	if (rc)
		return fail("snapshot-rm", rc);
	if (json_mode)
		print_name_tag(argv[2], argv[3], "");
	return 0;
}

static int cmd_restore(int argc, char **argv)
{
	int rc;

	if (argc != 4)
		return usage();
	rc = juno_restore(argv[2], argv[3]);
	if (rc)
		return fail("restore", rc);
	if (json_mode)
		print_name_tag(argv[2], argv[3], "");
	return 0;
}

struct fork_args {
	int argc, command_index, usage_rc;
	char **argv;
	struct run_args run;
};

/* the run options after NEW edit the spec the fork is built from */
static int fork_adjust(juno_spec *spec, int *detach, void *userdata)
{
	struct fork_args *fa = userdata;
	int rc = parse_run_options(fa->argc, fa->argv, spec, &fa->run, &fa->command_index);

	if (rc) {
		fa->usage_rc = rc;
		return -EINVAL;
	}
	if (json_mode && !fa->run.detach) {
		fputs("juno: fork --json needs -d\n", stderr);
		fa->usage_rc = EXIT_USAGE;
		return -EINVAL;
	}
	if (fa->command_index + 1 < fa->argc) {
		rc = juno_spec_set_argv(spec, fa->argv + fa->command_index + 1);
		if (rc)
			return rc;
	} else if (fa->command_index < fa->argc) {
		fputs("juno: no command given\n", stderr);
		fa->usage_rc = EXIT_USAGE;
		return -EINVAL;
	}
	*detach = fa->run.detach;
	return 0;
}

static int cmd_fork(int argc, char **argv)
{
	struct fork_args fa = { .argc = argc - 5, .argv = argv + 5 };
	int rc;

	if (argc < 5)
		return usage();
	for (int i = 0; i < fa.argc && strcmp(fa.argv[i], "--"); i++) {
		if (!strncmp(fa.argv[i], "--name", 6) || !strncmp(fa.argv[i], "--spec", 6) ||
		    !strncmp(fa.argv[i], "--preset", 8) || !strcmp(fa.argv[i], "-t") || !strcmp(fa.argv[i], "--tty")) {
			fprintf(stderr, "juno: fork: %s does not apply (the fork takes NAME's spec and the name NEW)\n", fa.argv[i]);
			return EXIT_USAGE;
		}
	}
	rc = juno_fork(argv[2], argv[3], argv[4], 0, fork_adjust, &fa);
	if (rc == -EINVAL && fa.usage_rc)
		return fa.usage_rc;
	if (rc == 0 && json_mode)
		print_started(argv[4]);
	return rc < 0 ? fail("fork", rc) : rc;
}

static int cmd_events(int argc, char **argv)
{
	int log = argc >= 3 && !strcmp(argv[2], "--log"), rc;

	/* inside a delegating cell, no NAME streams child_started / child_exited */
	if (argc == 2 + log && getenv("JUNO_BROKER"))
		rc = juno_cell_events(NULL, log, 1);
	else if (argc != 3 + log)
		return usage();
	else
		rc = juno_cell_events(argv[2 + log], log, 1);
	return rc ? fail("events", rc) : 0;
}

int main(int argc, char **argv)
{
	struct exec_options exec_opts = { .uid = -1, .gid = -1 };
	const char *cmd, *name;
	int rc;

	if (argc < 2)
		return usage();
	cmd = argv[1];
	for (int i = 2; i < argc && strcmp(argv[i], "--"); i++) {	/* --json is ours, wherever it sits before "--" */
		if (!strcmp(argv[i], "--json")) {
			json_mode = 1;
			memmove(argv + i, argv + i + 1, (argc - i) * sizeof *argv);
			argc--;
			i--;
		}
	}

	if (!strcmp(cmd, "probe") && argc > 2 && !strcmp(argv[2], "--keys")) {
		char keys[8192];

		rc = juno_probe_keys(argc > 3 ? argv[3] : "ns", keys, sizeof keys);
		if (rc) {
			fprintf(stderr, "juno: %s\n", juno_error());
			return 1;
		}
		fputs(keys, stdout);
		return 0;
	}
	if (!strcmp(cmd, "probe")) {
		char report[2048];

		const char *which = "ns";

		for (int i = 2; i + 1 < argc; i++) {
			if (!strcmp(argv[i], "--backend"))
				which = argv[i + 1];
		}
		rc = juno_probe(which, report, sizeof report);
		fputs(report, stdout);
		return rc ? 1 : 0;
	}
	if (!strcmp(cmd, "version") || !strcmp(cmd, "--version")) {
		puts("juno " JUNO_VERSION);
		return 0;
	}
	if (!strcmp(cmd, "run"))
		return cmd_run(argc - 2, argv + 2);
	if (!strcmp(cmd, "sh"))
		return cmd_sh(argc - 2, argv + 2);
	if (!strcmp(cmd, "tmux"))
		return cmd_tmux(argc - 2, argv + 2);
	if (!strcmp(cmd, "ps")) {
		int count = 0;

		if (json_mode) {
			fputs("{\"ok\":true,\"cells\":[", stdout);
			rc = juno_list_ex(print_row, &count);
			puts("]}");
			return rc ? 1 : 0;
		}
		printf("%-20s %-11s %-8s %-8s %-8s %s\n", "NAME", "STATE", "PID", "UPTIME", "RESTARTS", "PARENT");
		return juno_list_ex(print_row, NULL) ? 1 : 0;
	}
	if (!strcmp(cmd, "net") && argc >= 3)
		return cmd_net(argc, argv);
	if (!strcmp(cmd, "up") || !strcmp(cmd, "down")) {
		if (argc < 3)
			return usage();
		if (json_mode)
			return cmd_updown_json(cmd, argv[2]);
		rc = !strcmp(cmd, "up") ? juno_up(argv[2], stdout) : juno_down(argv[2], stdout);
		return rc ? 1 : 0;
	}
	if (!strcmp(cmd, "rmtree"))
		return cmd_rmtree(argc, argv);
	if (!strcmp(cmd, "qemu-host") && argc == 4)	/* hidden: the qemu backend's host cell */
		return juno_qemu_host(argv[2], argv[3]);
	if (!strcmp(cmd, "image"))
		return cmd_image(argc, argv);
	if (!strcmp(cmd, "policy"))
		return cmd_policy(argc, argv);
	if (!strcmp(cmd, "events") && (argc >= 3 || getenv("JUNO_BROKER")))
		return cmd_events(argc, argv);
	if (!strcmp(cmd, "snapshot"))
		return cmd_snapshot(argc, argv);
	if (!strcmp(cmd, "snapshots"))
		return cmd_snapshots(argc, argv);
	if (!strcmp(cmd, "snapshot-rm"))
		return cmd_snapshot_rm(argc, argv);
	if (!strcmp(cmd, "restore"))
		return cmd_restore(argc, argv);
	if (!strcmp(cmd, "fork"))
		return cmd_fork(argc, argv);

	if (argc < 3)
		return usage();
	if (!strcmp(cmd, "exec") && parse_exec_options(&argc, &argv, &exec_opts) < 0)
		return usage();
	name = argv[2];

	if (!strcmp(cmd, "status")) {
		char text[1024];

		rc = juno_cell_status(name, text, sizeof text);
		if (rc)
			return fail("status", rc);
		fputs(text, stdout);
		return 0;
	}
	if (!strcmp(cmd, "stop")) {
		int grace_s = DEFAULT_STOP_SECONDS;

		if (argc >= 5 && !strcmp(argv[3], "--time"))
			grace_s = atoi(argv[4]);
		rc = juno_cell_stop(name, grace_s);
		return rc ? fail("stop", rc) : 0;
	}
	if (!strcmp(cmd, "kill")) {
		int sig = argc >= 4 ? parse_signal(argv[3]) : SIGTERM;

		if (sig < 0) {
			fprintf(stderr, "juno: bad signal %s\n", argv[3]);
			return EXIT_USAGE;
		}
		rc = juno_cell_signal(name, sig);
		return rc ? fail("kill", rc) : 0;
	}
	if (!strcmp(cmd, "logs"))
		return cmd_logs(argc, argv);
	if (!strcmp(cmd, "rm"))
		return cmd_rm(argc, argv);
	if (!strcmp(cmd, "exec"))
		return cmd_exec(argc, argv, &exec_opts);
	return usage();
}
