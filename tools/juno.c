/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "juno.h"
#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <fcntl.h>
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
	int is_raw = 0, stdin_closed = 0;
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
			{ stdin_closed ? -1 : 0, POLLIN, 0 }, { master, POLLIN, 0 }, { done_fd, POLLIN, 0 },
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
		if (fds[0].revents & (POLLIN | POLLHUP)) {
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
	fputs("usage: juno probe [--backend ns|qemu] | version\n"
	      "       juno run [options] [--backend ns|qemu] [--dry-run] [--quiet] -- cmd [args...]\n"
	      "       juno ps | status NAME | exec NAME -- cmd | stop NAME [--time S]\n"
	      "       juno kill NAME [SIG] | logs [-f] NAME | rm [-f] NAME | net ls | net rm NAME\n"
	      "       juno up DIR | down DIR | exec [-t] [--user U[:G]] NAME -- cmd\n"
	      "       juno events [--log] NAME | policy check FILE [run options]\n"
	      "       juno snapshot NAME TAG | snapshots NAME | snapshot-rm NAME TAG | restore NAME TAG\n"
	      "       juno fork NAME TAG NEW [-d] [run options] [-- cmd]\n"
	      "       --json (run -d --name, ps, rm, up, down, snapshot*, restore, fork -d): result on stdout\n"
	      "run options: --name NAME  -d  --spec FILE  --root host-ro|dir:PATH|overlay[:UPPER]\n"
	      "  --layer PATH  --bind SRC:DST  --bind-ro SRC:DST  --bind-cow SRC:DST[:UPPER]\n  --tmpfs DST  --net none|host|shared:NAME\n"
	      "  --publish [ADDR:]HOSTPORT:CELLPORT  --hostname N  --env K=V  --cwd P  --mem BYTES\n"
	      "  --pids N  --nofile N  --cpu-weight N  --timeout SECONDS  --seccomp default|strict|off\n"
	      "  --keep-cap CAP  --landlock-ro PATH  --landlock-rw PATH  --init tiny|none  --init-dumpable yes|no  --nesting\n"
	      "  --restart no|on-failure|always  --max-restarts N  --compat32  -t\n"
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
	"qemu.image", "qemu.share", "qemu.cpus", "max-restarts", "idmap", "user", "preset", "workspace", "broker",
	"mem-fallback", "tmp-size", "run-size", "shm-size", "tmpfs-size", "log-max", "egress-deny",
	"egress-allow", "egress-proxy-allow", "mask", "mask-opt", "policy", "egress-route",
	"egress-route-header", "secret-source", "snapshot-include", "delegate", "delegate-max-cells", "delegate-max-mem",
	"delegate-max-pids", "delegate-max-disk", "disk-max", "apparmor", "apparmor-opt",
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
