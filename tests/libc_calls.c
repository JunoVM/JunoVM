/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Ordinary libc calls a real program makes at startup and soon after: TLS
 * and a thread, signal handlers (on i386 the plain ones return through the
 * old sigreturn), fork, select, SysV shared memory, the clock, openat2 and
 * Landlock (newer calls a runtime may use without a fallback). Built for the
 * host and with -m32; prints "libc-calls ok" or the first failure. */
#include <fcntl.h>
#include <linux/landlock.h>
#include <linux/openat2.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <sys/select.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static __thread int tls = 7;
static volatile sig_atomic_t hits;

static void on_signal(int sig) { (void)sig; hits++; }
static void *thread_main(void *arg) { return arg; }

#define CHECK(cond, what) do { if (!(cond)) { printf("libc-calls FAIL %s\n", what); return 1; } } while (0)

int main(void)
{
	pthread_t t;
	CHECK(pthread_create(&t, NULL, thread_main, NULL) == 0 && pthread_join(t, NULL) == 0 && tls == 7, "thread");
	signal(SIGUSR1, on_signal);
	raise(SIGUSR1);
	CHECK(hits == 1, "signal");
	pid_t pid = fork();
	if (pid == 0)
		_exit(3);
	int st = 0;
	CHECK(pid > 0 && waitpid(pid, &st, 0) == pid && WEXITSTATUS(st) == 3, "fork");
	struct timeval tv = { 0, 1000 };
	CHECK(select(0, NULL, NULL, NULL, &tv) == 0, "select");
	int id = shmget(IPC_PRIVATE, 4096, 0600);
	CHECK(id >= 0, "shmget");
	void *p = shmat(id, NULL, 0);
	shmctl(id, IPC_RMID, NULL);
	CHECK(p != (void *)-1 && shmdt(p) == 0, "shmat");
	struct timespec ts;
	CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0, "clock");
	struct open_how how = { .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC, .resolve = RESOLVE_NO_SYMLINKS };
	CHECK(syscall(SYS_openat2, AT_FDCWD, "/", &how, sizeof how) >= 0, "openat2");
	CHECK(syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION) >= 0, "landlock");
	printf("libc-calls ok\n");
	return 0;
}
