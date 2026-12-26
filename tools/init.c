/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* The init of a cell: a separate static image, exec'd inside the cell so that nothing of the
 * launcher (environment, argument list, heap) survives in pid 1.
 * usage: juno-init vPROTO PAYLOAD_PID TIMEOUT_MS TIMEOUT_FD DUMPABLE */
#include <errno.h>
#include "juno.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define EXIT_INIT_FAILED 125
#define INIT_PROTO "1"
#define INIT_ARGC 6
#define MAX_SIGNAL 32

static volatile pid_t payload_pid;
static volatile sig_atomic_t timed_out;
static int timeout_fd = -1;

static void forward_signal(int sig)
{
	if (payload_pid > 0)
		kill(payload_pid, sig);
}

static void on_timeout(int sig)
{
	(void)sig;
	timed_out = 1;
	if (timeout_fd >= 0) {
		ssize_t written = write(timeout_fd, "T", 1);

		(void)written;
	}
	if (payload_pid > 0)
		kill(payload_pid, SIGKILL);
}

/* Signals the init must keep for itself (or cannot catch). */
static int is_reserved_signal(int sig)
{
	return sig == SIGALRM || sig == SIGKILL || sig == SIGSTOP || sig == SIGCHLD || sig == SIGSEGV ||
	       sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGTRAP;
}

static void start_timeout(long ms)
{
	struct sigaction action = { .sa_handler = on_timeout };
	struct itimerval timer = { .it_value = { ms / 1000, (ms % 1000) * 1000 } };

	sigemptyset(&action.sa_mask);
	sigaction(SIGALRM, &action, NULL);
	if (!timer.it_value.tv_sec && !timer.it_value.tv_usec)
		timer.it_value.tv_usec = 1;
	setitimer(ITIMER_REAL, &timer, NULL);
}

int main(int argc, char **argv)
{
	struct sigaction forward = { .sa_handler = forward_signal, .sa_flags = SA_RESTART };
	sigset_t no_signals;
	long timeout_ms;
	int dumpable;

	if (argc == 2 && !strcmp(argv[1], "--version")) {
		puts("juno-init " JUNO_VERSION);
		return 0;
	}
	if (argc < 2 || strcmp(argv[1], "v" INIT_PROTO)) {
		fprintf(stderr, "juno-init: version mismatch with juno (init speaks %s, got %s); "
			"juno and juno-init must come from the same build\n", INIT_PROTO,
			argc < 2 ? "none" : argv[1]);
		return EXIT_INIT_FAILED;
	}
	if (argc != INIT_ARGC) {
		fprintf(stderr, "juno-init: expected %d args, got %d\n", INIT_ARGC - 1, argc - 1);
		return EXIT_INIT_FAILED;
	}
	payload_pid = atoi(argv[2]);
	timeout_ms = atol(argv[3]);
	timeout_fd = atoi(argv[4]);
	dumpable = atoi(argv[5]);
	if (payload_pid <= 0) {
		fprintf(stderr, "juno-init: bad payload pid %s\n", argv[2]);
		return EXIT_INIT_FAILED;
	}

	/* dumpable lets the payload (and exec'd tools) inspect us; init-dumpable = no forbids it */
	prctl(PR_SET_DUMPABLE, dumpable ? 1 : 0);

	sigfillset(&forward.sa_mask);
	for (int sig = 1; sig < MAX_SIGNAL; sig++) {
		if (!is_reserved_signal(sig))
			sigaction(sig, &forward, NULL);
	}
	if (timeout_ms > 0)
		start_timeout(timeout_ms);

	sigemptyset(&no_signals);
	sigprocmask(SIG_SETMASK, &no_signals, NULL);	/* the caller left everything blocked until now */

	/* reap orphans; leave with the payload's status */
	for (;;) {
		int status;
		pid_t child = waitpid(-1, &status, 0);

		if (child < 0) {
			if (errno == EINTR)
				continue;
			_exit(EXIT_INIT_FAILED);
		}
		if (child != payload_pid)
			continue;
		if (WIFEXITED(status))
			_exit(WEXITSTATUS(status));
		_exit(128 + WTERMSIG(status));
	}
}
