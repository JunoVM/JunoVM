/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef JUNO_H
#define JUNO_H

#include <stddef.h>
#include <stdio.h>
#include <stdint.h>

#define JUNO_VERSION "0.1.0"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct juno_spec juno_spec;
typedef struct juno_cell juno_cell;

enum { JUNO_ROOT_HOST_RO = 1, JUNO_ROOT_DIR, JUNO_ROOT_OVERLAY, JUNO_ROOT_IMAGE };
enum { JUNO_MOUNT_BIND = 1, JUNO_MOUNT_TMPFS, JUNO_MOUNT_MASK, JUNO_MOUNT_COW };
#define JUNO_MNT_RO 0x1u
#define JUNO_MASK_OPTIONAL 0x1u	/* juno_spec_add_mask: skip when the path does not exist */
#define JUNO_APPARMOR_OPTIONAL 0x1u	/* juno_spec_set_apparmor: skip when AppArmor or the profile is absent */
enum { JUNO_NET_NONE = 1, JUNO_NET_HOST, JUNO_NET_SHARED, JUNO_NET_NAT };
enum { JUNO_RESTART_NO = 0, JUNO_RESTART_ON_FAILURE, JUNO_RESTART_ALWAYS };
enum {
	JUNO_LIMIT_MEMORY = 1,	/* bytes */
	JUNO_LIMIT_PIDS,	/* tasks, including the cell init */
	JUNO_LIMIT_CPU_WEIGHT,	/* cgroup cpu.weight, 1..10000; cgroup only */
	JUNO_LIMIT_NOFILE,
	JUNO_LIMIT_TIMEOUT_MS,	/* enforced by juno_cell_wait() */
	JUNO_LIMIT_DISK,	/* bytes; soft cap on a named cell's uppers, checked by its supervisor */
	JUNO_LIMIT_MAX
};
enum {
	JUNO_SECCOMP_DEFAULT = 0, JUNO_SECCOMP_STRICT, JUNO_SECCOMP_OFF, JUNO_SECCOMP_ALLOWLIST,
	JUNO_SECCOMP_LEARN, JUNO_SECCOMP_FILE, JUNO_SECCOMP_DENYLIST, JUNO_SECCOMP_ABI
};
enum { JUNO_INIT_TINY = 0, JUNO_INIT_NONE };
#define JUNO_LL_READ  0x1u
#define JUNO_LL_WRITE 0x2u
#define JUNO_LL_OPTIONAL 0x4u	/* skip the rule when the path does not exist */

juno_spec *juno_spec_new(void);
void       juno_spec_free(juno_spec *);
int        juno_spec_set_backend(juno_spec *, const char *name);
const char *juno_spec_backend(const juno_spec *);
int        juno_spec_set_root(juno_spec *, int kind, const char *path);
int        juno_spec_add_layer(juno_spec *, const char *lower);
int        juno_spec_add_mount(juno_spec *, int kind, const char *src,
               const char *dst, unsigned flags);
/* DST shows lower through an overlay whose writes go to upper (NULL: a per-cell dir of a named cell). */
int        juno_spec_add_cow(juno_spec *, const char *lower, const char *dst, const char *upper);
/* Hides a path: a directory shows an empty read-only tmpfs, a file an empty read-only file. */
int        juno_spec_add_device(juno_spec *, const char *path);
int        juno_spec_add_mask(juno_spec *, const char *path, unsigned flags);
void       juno_spec_clear_masks(juno_spec *);
void       juno_spec_uncow(juno_spec *);
/* Attach a policy file; a policy already attached is tightened (intersected), never widened. */
int        juno_spec_set_policy(juno_spec *, const char *file);
/* 0 when the spec passes its policy (spec, JUNO_POLICY, the inherited in-cell policy), else
 * -EKEYREJECTED (code POLICY_DENIED) with the offending key in key and the reason in juno_error(). */
int        juno_spec_check_policy(const juno_spec *, char *key, size_t keylen);
int        juno_spec_set_net(juno_spec *, int mode, const char *name);
int        juno_spec_set_limit(juno_spec *, int which, uint64_t value);
void       juno_spec_clear_limits(juno_spec *);
int        juno_spec_set_seccomp(juno_spec *, int profile);
int        juno_spec_keep_cap(juno_spec *, int cap);
void       juno_spec_clear_keepcaps(juno_spec *);
int        juno_spec_add_landlock(juno_spec *, const char *path, unsigned access);
void       juno_spec_clear_landlock(juno_spec *);
int        juno_spec_set_argv(juno_spec *, char *const argv[]);
int        juno_spec_set_env(juno_spec *, const char *name, const char *value);
int        juno_spec_set_cwd(juno_spec *, const char *path);
int        juno_spec_set_hostname(juno_spec *, const char *name);
/* Switch the payload into profile at exec (AppArmor, ns backend). NULL clears. A profile name is
 * 1..255 bytes without whitespace; with JUNO_APPARMOR_OPTIONAL a missing AppArmor or profile is
 * skipped, otherwise the start fails. */
int        juno_spec_set_apparmor(juno_spec *, const char *profile, unsigned flags);
int        juno_spec_set_stdio(juno_spec *, int in, int out, int err);
int        juno_spec_pass_fd(juno_spec *, int host_fd, int cell_fd);
int        juno_spec_set_init(juno_spec *, int mode);
int        juno_spec_set_nesting(juno_spec *, int allow);
int        juno_spec_set_init_dumpable(juno_spec *, int dumpable);
void       juno_spec_clear_init_dumpable(juno_spec *);
int        juno_spec_set_compat32(juno_spec *, int allow);	/* x86_64 only */
int        juno_spec_set_idmap_full(juno_spec *, int full);	/* cell ids 1.. map to the caller's subuid range */
int        juno_spec_set_user(juno_spec *, int uid, int gid);	/* gid < 0: same as uid */
void       juno_spec_clear_user(juno_spec *);
int        juno_spec_apply_preset(juno_spec *, const char *name);	/* "agent", "service" */
int        juno_spec_set_tty(juno_spec *, int on);		/* give the payload a pty (run -t) */
int        juno_spec_add_publish(juno_spec *, const char *hostport_cellport);
int        juno_spec_set_restart(juno_spec *, int policy, int max_restarts);
/* Same keys as the CLI options and the text spec ("bind", "mem", "argv", ...). */
int        juno_spec_set_option(juno_spec *, const char *key, const char *value);
/* Readers for the fields the CLI sugar of "juno sh" has to leave alone when they were set: */
const char *juno_spec_cwd(const juno_spec *);
const char *juno_spec_hostname(const juno_spec *);
int        juno_spec_net(const juno_spec *);
/* The i-th environment entry ("K=V"), NULL past the end. */
const char *juno_spec_env_at(const juno_spec *, int i);
int        juno_spec_load(const char *path, juno_spec **out);
int        juno_spec_save(const juno_spec *, const char *path);

int        juno_start(const juno_spec *, juno_cell **out);
int        juno_cell_fd(const juno_cell *);	/* readable on exit */
int        juno_cell_pid(const juno_cell *);
int        juno_cell_wait(juno_cell *, int *status, int timeout_ms);
int        juno_cell_timed_out(const juno_cell *);
int        juno_cell_kill(juno_cell *, int sig);
void       juno_cell_free(juno_cell *);
/* Runs argv inside the cell using the caller's fds 0, 1 and 2; *status is a wait status. */
int        juno_cell_exec(juno_cell *, char *const argv[], int *status);
/* Same with a pty created inside the cell: returns its master and an fd to hand to
 * juno_cell_exec_wait() once it becomes readable. */
int        juno_cell_exec_tty(juno_cell *, char *const argv[], int *master, int *donefd);
int        juno_cell_exec_wait(juno_cell *, int donefd, int *status);
int        juno_cell_tty(const juno_cell *);	/* pty master of a spec with tty set, or -1 */
int        juno_cell_set_exec_user(juno_cell *, int uid, int gid);	/* user for later exec calls */

/* Named cells. juno_run_named supervises in this process (or a daemon when detach is set)
 * and returns the payload exit code (0 when detached and started) or a negative errno. */
int        juno_run_named(const juno_spec *, const char *name, int detach);
int        juno_cell_open(const char *name, juno_cell **out);
typedef void (*juno_list_fn)(const char *name, const char *state, int pid,
               long uptime_s, int restarts, void *ud);
int        juno_list(juno_list_fn fn, void *ud);
/* Same with the delegating cell that started the cell ("" for none). Inside a delegating cell the
 * list is that cell's own children (JUNO_BROKER, see docs/delegation.md). */
typedef void (*juno_list_ex_fn)(const char *name, const char *state, int pid,
               long uptime_s, int restarts, const char *parent, void *ud);
int        juno_list_ex(juno_list_ex_fn fn, void *ud);
int        juno_cell_status(const char *name, char *buf, size_t len);
int        juno_cell_stop(const char *name, int grace_s);
int        juno_cell_signal(const char *name, int sig);
int        juno_cell_logs(const char *name, int follow, int fd);
int        juno_cell_remove(const char *name, int force);
/* Stream the cell's event frames as JSON lines to fd until the supervisor ends; log != 0 also asks
 * for "log" events. Returns 0 at the end of the stream or a negative errno. */
int        juno_cell_events(const char *name, int log, int fd);
const char *juno_err_code(int err);	/* protocol error code of a positive errno */	/* protocol error code of a positive errno */
/* Snapshots and forks of a named cell with an overlay root. A snapshot is a copy of the overlay upper
 * and of the rw binds the spec lists with "snapshot-include", stored under the cell's data dir. */
struct juno_snapshot_info {
	char tag[65];
	int64_t created;		/* unix time */
	uint64_t size;			/* bytes of regular files captured */
	char spec_hash[17];		/* hash of the cell's spec when it was taken */
	const char *const *include;	/* cell paths of the included binds */
	int ninclude;
};
typedef void (*juno_snapshot_fn)(const struct juno_snapshot_info *, void *ud);
/* A running cell is frozen through its cgroup for the copy; without a cgroup it must be stopped
 * (-ENOTEMPTY, code NOT_STOPPED). The tag is 1 to 64 of [A-Za-z0-9_.-] and must be new. */
int        juno_snapshot(const char *name, const char *tag, uint64_t *size);
int        juno_snapshot_list(const char *name, juno_snapshot_fn fn, void *ud);
int        juno_snapshot_remove(const char *name, const char *tag);
/* Start cell newname from snapshot tag of cell name: the snapshot becomes an extra read-only lower
 * layer, the upper starts empty, included binds are copied into newname's own data dir. adjust (may
 * be NULL) edits the spec first, like run options, and may change detach. The cell's policy applies and counts for max-cells.
 * Returns what juno_run_named returns. */
int        juno_fork(const char *name, const char *tag, const char *newname, int detach,
               int (*adjust)(juno_spec *, int *detach, void *), void *ud);
/* Put a stopped cell back to the snapshot: upper and included binds are replaced by staged copies. */
int        juno_restore(const char *name, const char *tag);
int        juno_net_list(char *buf, size_t len);
/* juno up/down: every .cell file of DIR as a named detached cell; one report line per cell on out */
int        juno_up(const char *dir, FILE *out);
int        juno_down(const char *dir, FILE *out);
int        juno_rmtree(const char *path);	/* also removes files owned by the caller's subuids */
int        juno_idmap_full_available(char *why, size_t len);
int        juno_pasta_available(char *version, size_t len);
int        juno_net_remove(const char *name);

/* Validates the spec against its backend and prints the command lines a boot would run (qemu only). */
int        juno_dry_run(const juno_spec *, FILE *out);
int        juno_probe(const char *backend, char *report, size_t len);
/* Every spec key with what the backend does with it, one "KEY STATUS" line each: supported, ns-only
 * or refused (another reason). Value-specific refusals ("seccomp = strict") follow as lines of
 * their own. Read from the tables start-time validation uses. NULL backend means ns. */
int        juno_probe_keys(const char *backend, char *buf, size_t len);
/* The caveats the last validation of the qemu backend (juno_start or juno_dry_run) accepted
 * instead of refusing: keys a preset set that a VM does not apply, one "caveat: ... not applied:
 * the VM is the boundary" line each. Empty when it accepted none; returns the bytes written. */
int        juno_qemu_caveats(char *report, size_t len);
/* The same for the docker backend: "caveat: ... not applied: docker is the boundary" lines. */
int        juno_docker_caveats(char *report, size_t len);
const char *juno_error(void);
int        juno_cap_from_name(const char *name_or_number);

#ifdef __cplusplus
}
#endif
#endif
