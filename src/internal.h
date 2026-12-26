/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef JUNO_INTERNAL_H
#define JUNO_INTERNAL_H

#include "juno.h"
struct json;
#include <stdbool.h>
#include <stdio.h>
#include <sys/types.h>

#define JUNO_MNT_OPT 0x2u	/* mask: optional */
#define JUNO_MNT_DEVICE 0x10u	/* a granted host device node: bound at its own path */
#define JUNO_MNT_INTERNAL 0x8u	/* added by the supervisor after the policy check; never saved */
struct juno_mount { int kind; char *src, *dst; unsigned flags; char *lower; };	/* cow: src is the upper */
struct juno_policy;
#define JUNO_POLICY_ID_LEN 17
struct juno_ll { char *path; unsigned access; };
struct juno_fdmap { int src, dst; };

enum { QO_ARCH, QO_MACHINE, QO_KERNEL, QO_INITRD, QO_IMAGE, QO_SHARE, QO_CPUS, QO_IMAGE_CACHE, QO_HOST_CELL, QO_INNER, QO_DOCKER_IMAGE, QO_MAX };
#define QO_QEMU_MAX QO_DOCKER_IMAGE	/* qemu.* keys come first, then docker.* */
extern const char *const juno_qemu_keys[QO_MAX];

struct juno_spec {
	char backend[16];
	char *qemu_opt[QO_MAX];		/* qemu.* backend options, NULL = default */
	int root_kind;
	char *root_path;		/* image root: the upper, filled in at start */
	char *image;			/* image root: the image name */
	char **layers; int nlayers;
	struct juno_mount *mounts; int nmounts;
	int net;
	uint64_t limit[JUNO_LIMIT_MAX];
	bool limit_set[JUNO_LIMIT_MAX];
	int seccomp;
	long *seccomp_nrs; int seccomp_nn;		/* file: profile, native and i386 allow numbers */
	long *seccomp_nrs32; int seccomp_nn32;
	char *seccomp_path;	/* file: PATH, as given (not saved as a bare key) */
	char learn_out[600];	/* not saved: where a learn cell writes its list (supervisor sets it) */
	uint64_t keepcaps;
	struct juno_ll *ll; int nll;
	char **argv;
	char **env; int nenv;		/* "K=V" strings */
	char *cwd, *hostname;
	char *apparmor;			/* profile to switch to at exec; NULL = stay as we are */
	bool apparmor_opt;		/* skip the switch when AppArmor or the profile is absent */
	int stdio[3];
	struct juno_fdmap *fds; int nfds;
	int init;
	char *netname;
	int init_nodump, init_dump_set, nesting, restart, max_restarts, compat32;
	bool compat_pids;		/* sh --compat: share the host pid namespace (not saved for qemu) */
	bool nat_host, nat_lan, idmap_full, user_set;
	char **egress_deny, **egress_allow; int n_deny, n_allow;
	char **proxy_allow; int nproxy;
	char **routes; int nroutes;		/* "NAME=https://host:port[/base]" */
	char **route_hdrs; int nrhdr;		/* "NAME:Header=secret:SECRET" */
	char *secret_source;		/* "file:DIR" or "env:PREFIX"; host side only */
	int uid, gid;
	bool tty;			/* not saved */
	char **pubs; int npubs;
	bool die_with_parent;		/* not saved */
	bool mem_fallback;		/* RLIMIT_AS instead of a cgroup when none is usable */
	struct juno_policy *policy;
	char policy_root[JUNO_POLICY_ID_LEN];	/* id of the outermost policy, empty without one */
	char *preset_used;
	char **snap_inc; int nsnap_inc;	/* snapshot-include: cell paths of rw binds a snapshot also captures */
	uint64_t tmp_size, run_size, shm_size, tmpfs_size, log_max;	/* 0 = default */
	bool delegate;			/* the cell gets a sub-broker at /run/juno.sock (delegate.c) */
	uint64_t deleg_cells, deleg_mem, deleg_pids, deleg_disk;	/* quotas over all live descendants, 0 = none */
	char *parent;			/* host name of the delegating cell that started this one */
	/* chroot options (spec.md "Chroot options"); fixed buffers so a copy needs no care */
	bool mount_ok;			/* mount = allow */
	bool host_ipc, host_uts;	/* host-ns = ipc / uts */
	bool pristine_root, ctty_keep;
	bool ns_child;			/* ns = child: the payload runs in a child nexus namespace */
	int proc_mode, sys_mode, dev_mode;	/* JUNO_FS_*; 0 = the default */
	char userspec[256];		/* "" = unset */
	char groups[1024];		/* "" = unset */
};

enum { JUNO_FS_DEFAULT = 0, JUNO_FS_FRESH, JUNO_FS_HOST, JUNO_FS_NONE };
/* ns: userspec/groups resolved in the root's /etc; 0 or -errno with juno_seterr */
#define JUNO_MAX_GROUPS 64
struct juno_runas { bool set; int uid, gid, ngroups; bool groups_set; unsigned groups[JUNO_MAX_GROUPS]; };
int juno_resolve_runas(const juno_spec *s, struct juno_runas *out);
/* 0, or -EINVAL with juno_seterr when a chroot key is set on a backend other than ns */
int juno_chroot_opts_ns_only(const juno_spec *s);

/* One refusal of a backend: the spec's key is flagged when SET is true. OPTS lists the report names
 * it covers (comma separated, NULL when it is no spec key), CAVEAT names what a preset's own default
 * turns it into instead of a refusal. */
struct juno_rule {
	const char *key, *why, *opts;
	bool (*set)(const juno_spec *s);
	const char *caveat;
	int cls;
};
extern const struct juno_rule juno_qemu_rules[], juno_docker_root_rules[], juno_docker_rules[];
extern const size_t juno_qemu_nrules, juno_docker_nroot_rules, juno_docker_nrules;
int juno_rules_check(const struct juno_rule *rules, size_t n, const juno_spec *s,
		     int (*refuse)(const char *key, const char *why), bool (*preset)(const juno_spec *s, const char *what));
const char *juno_spec_option_key(size_t i);

struct juno_backend;
struct juno_cell {
	const struct juno_backend *be;
	int pidfd, pid;
	bool done, timed_out;
	int status;
	uint64_t deadline_ms;		/* 0 = none */
	char *workdir, *cgroup;		/* removed on release */
	char *cgprocs;			/* cgroup.procs that exec'd processes join */
	char *rm_upper;			/* temp upper of an unnamed image cell */
	char *rm_resolv;		/* resolv.conf mountpoint we created in a dir/overlay root */
	int tmofd, ttyfd;		/* init timeout report; pty master of run -t */
	pid_t learnpid;			/* --seccomp learn: the process serving the listener */
	int ipidfd;			/* the cell init (pidfd), may differ from pidfd */
	pid_t fwdpid;			/* publish forwarder */
	juno_spec *spec;		/* private copy, used by exec */
	char *name;			/* remote cell handle: control socket owner */
	pid_t pastapid, proxypid;			/* pasta attached to a nat cell */
	char mntid[40];			/* mount namespace of the cell, to find exec'd processes of a host-pid cell */
	bool exec_user_set;
	int exec_uid, exec_gid;
};

struct juno_backend {
	const char *name;
	int (*probe)(char *report, size_t len);
	int (*start)(const juno_spec *, juno_cell *);
	int (*kill)(juno_cell *, int sig);
	int (*wait)(juno_cell *, int *status, int timeout_ms);
	int (*exec)(juno_cell *, char *const argv[], int *status);
	int (*exec_tty)(juno_cell *, char *const argv[], int *master, int *donefd);
	int (*exec_done)(juno_cell *, int donefd, int *status);
	void (*release)(juno_cell *);
	int (*validate)(const juno_spec *);
	int (*dry_run)(const juno_spec *, FILE *out);
};

extern const struct juno_backend juno_ns_backend, juno_qemu_backend, juno_docker_backend;
/* supervisor.c: the name of the cell being supervised, NULL elsewhere (docker names its container) */
extern const char *juno_cell_name_hint;
/* supervisor.c: the control connection of the exec request this helper serves; -1 elsewhere.
 * A backend that relays the command itself (qemu) stops when it hangs up. */
extern int juno_exec_caller_fd;
int juno_qemu_set_opt(juno_spec *spec, int which, const char *value);
/* the generated command lines; accels are the -accel options in try order
 * (Linux "kvm","tcg"; Windows "whpx","tcg", src/win/qemu_win.c) */
int juno_qemu_dry_run(const juno_spec *s, FILE *out, const char *const *accels);
/* the juno binary for a cell to run: $JUNO_BIN, this process when it is juno, or next to juno-init */
int juno_find_bin(char *out, size_t len);
/* the hidden `juno qemu-host RUNDIR TIMEOUT_MS`: the boot, inside the host cell */
int juno_qemu_host(const char *rundir, const char *timeout_ms);
const struct juno_backend *juno_backend_find(const char *name);
int juno_backend_need(const struct juno_backend *be, const char *name);

void juno_seterr(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
uint64_t juno_now_ms(void);
int juno_append(char ***arr, int *n, char *item);
int juno_parse_number(const char *value, uint64_t *out);
int juno_parse_size(const char *value, uint64_t *out);
int juno_kv_read(FILE *fp, const char *label, int (*fn)(void *ud, const char *key, const char *value), void *ud);
/* 1 when profile is NULL (clears) or a name a profile switch may carry: 1..255 bytes, no whitespace */
int juno_apparmor_profile_valid(const char *profile);
/* probe.c: the two "apparmor" lines appended to every backend's report */
void juno_apparmor_report(char *buf, size_t len);

/* ctl.c: protocol v1 client pieces shared with delegate.c */
int ctl_read_frame(int fd, char **body, size_t *body_len, int *resp_fd);
int ctl_send_frame(int fd, const char *text, size_t len, const int *fds, int nfds);
int ctl_v1_connect(const char *name);
int ctl_v1_request(int fd, const char *op, const char *extra, const int *fds, int nfds, struct json **out, int *resp_fd);
int ctl_reply_status(const struct json *reply);
int ctl_read_json(int fd, struct json **reply, int *resp_fd);
int ctl_parse_frame(const char *buf, size_t len, char **body, size_t *body_len);
int ctl_decode_json(const char *text, size_t len, struct json **reply, char *errtext, size_t errlen);
int ctl_lock_held(const char *runtime_dir);
int ctl_state_value(const char *path, const char *key, char *out, size_t len);
int juno_cell_stop_nowait(const char *name, int grace_s);
int juno_broker_active(void);
/* bclient.c: the same operations through the sub-broker (JUNO_BROKER) */
int juno_bc_start(const juno_spec *s, const char *name, int detach);
int juno_bc_list(juno_list_ex_fn fn, void *ud);
int juno_bc_remove(const char *name, int force);
int juno_bc_snapshot(const char *name, const char *tag, uint64_t *size);
int juno_bc_restore(const char *name, const char *tag);
int juno_bc_snapshot_rm(const char *name, const char *tag);
int juno_bc_snapshot_list(const char *name, juno_snapshot_fn fn, void *ud);
int juno_bc_fork(const char *name, const char *tag, const char *newname, int detach,
	int (*adjust)(juno_spec *, int *detach, void *), void *ud);
/* the "parent" of a stored spec ("" when none) */
int juno_cell_parent(const char *name, char *out, size_t len);

/* delegate.c: sub-broker of a cell that says delegate = yes */
#define JUNO_BROKER_PATH "/run/juno.sock"
#define JUNO_BROKER_BIN "/run/juno/bin/juno"
#define JUNO_BROKER_ENV "JUNO_BROKER"
int juno_deleg_prepare(juno_spec *s, const char *bsock_path);
/* serve one broker request in a forked helper; never returns */
void juno_deleg_serve(const juno_spec *self, const char *name, int fd, const char *body, size_t len,
	const int *fds, int nfds) __attribute__((noreturn));
struct juno_deleg_watch { char **names; int n; };
/* children of name that appeared or vanished since the last call: cb(ud, event, child, status) */
void juno_deleg_poll(const char *name, struct juno_deleg_watch *w,
	void (*cb)(void *ud, const char *event, const char *child, int pid, int status), void *ud);
void juno_deleg_watch_free(struct juno_deleg_watch *w);
/* stop and remove every child of name (descendants follow through their own supervisors) */
void juno_deleg_reap(const char *name, int grace_s);
/* remove the leftover state of children whose supervisor is gone */
void juno_deleg_sweep(const char *name);
void juno_deleg_drop_lock(void);

/* policy.c */
struct juno_policy *juno_policy_new(void);
void juno_policy_free(struct juno_policy *p);
struct juno_policy *juno_policy_dup(const struct juno_policy *p);
int juno_policy_add_root(struct juno_policy *p, const char *path);
int juno_policy_load(const char *path, struct juno_policy **out);
int juno_policy_parse_text(const char *text, const char *label, struct juno_policy **out);
void juno_policy_write(const struct juno_policy *p, FILE *f);
int juno_policy_tighten(struct juno_policy **dst, const struct juno_policy *src);	/* takes a copy */
/* env and in-cell inherited policy folded into *out (which may start NULL) */
int juno_policy_inherit(struct juno_policy **out);
/* 0 or -EKEYREJECTED; name != NULL also enforces max-cells; canon (a copy of s) gets rw sources rewritten to realpaths */
int juno_policy_verify(const juno_spec *s, const char *name, juno_spec *canon, char *key, size_t klen);
int juno_policy_exec_allowed(const juno_spec *s);
#define JUNO_POLICY_IN_CELL "/run/.juno-policy"
#define JUNO_CELL_MARK "/run/.juno-cell"	/* present in a cell that carries an inherited policy */
void juno_policy_root_id(const struct juno_policy *p, char out[JUNO_POLICY_ID_LEN]);
/* serialise max-cells checks of one policy family: *fd is a held flock (-1: no policy), close it after the spec is saved */
int juno_policy_stamp(juno_spec *s);
int juno_policy_lock(const juno_spec *s, int *fd);
/* start-time plan: per mount the checked canonical path of each rw source (NULL else, malloc'd), whether
 * the mount may keep device nodes, and the dir root / overlay upper path; the cell opens exactly these
 * without following symlinks and mounts from that fd. 0 or -EKEYREJECTED */
int juno_policy_pin(const juno_spec *s, char **mpath, unsigned char *devok, char **rpath);
int juno_policy_text(const juno_spec *s, char **text);
int juno_spec_write(const juno_spec *s, FILE *f);
void juno_put_key_value(FILE *fp, const char *key, const char *value);	/* "key = value" with the value escaped */
int juno_spec_read(FILE *f, const char *label, juno_spec **out);
int juno_spec_parse_text(const char *text, size_t len, const char *label, juno_spec **out);
juno_spec *juno_spec_dup(const juno_spec *s);
#define JUNO_MAX_VALUE (1u << 20)	/* longest accepted value; keeps every spec line far below the reader limit */
int juno_parse_cidr(const char *t, uint32_t *addr, int *plen);
int juno_spec_add_egress(juno_spec *s, int allow, const char *cidr);
int juno_spec_add_proxy_allow(juno_spec *s, const char *hp);
int juno_spec_add_route(juno_spec *s, const char *value);
int juno_spec_add_route_header(juno_spec *s, const char *value);
int juno_spec_set_secret_source(juno_spec *s, const char *value);

#define ROUTE_NAME_MAX 48
#define ROUTE_HOST_MAX 256
#define ROUTE_BASE_MAX 256
#define ROUTE_HDR_MAX 64
#define SECRET_NAME_MAX 64
#define SECRET_VALUE_MAX 4096
struct juno_route { char name[ROUTE_NAME_MAX]; char host[ROUTE_HOST_MAX]; int port; char base[ROUTE_BASE_MAX]; };
/* split a stored route / header entry; 0 or -EINVAL */
int juno_route_split(const char *entry, struct juno_route *out);
int juno_route_header_split(const char *entry, char *route, char *hdr, char *secret);

/* host-side secret lookup, pluggable by scheme (secret.c) */
int juno_secret_scheme_ok(const char *source);
int juno_secret_check(const char *source, const char *name);
/* value without trailing newline into out (NUL-terminated); length or -errno */
int juno_secret_read(const char *source, const char *name, char *out, size_t cap);
int juno_preset_param(juno_spec *s, const char *key, const char *value);
int juno_cgroups_usable(void);
int juno_put_file_at(int dfd, const char *name, const char *data, size_t n);
int juno_mkdir_secure(const char *path, int nverify);
int juno_spec_save_at(const juno_spec *s, int dfd, const char *name);
int juno_dirs(const char *name, char *rdir, char *ddir, size_t len);
int juno_valid_name(const char *name);
int juno_rm_tree(const char *path);
/* image_root.c: root = image:NAME as an overlay spec; *tmp_upper is set for an unnamed cell */
int juno_image_name_ok(const char *name);
int juno_image_expand(const juno_spec *spec, juno_spec **out, char **tmp_upper);
/* an image USER that is root or absent: nothing to apply */
int juno_image_user_is_root(const char *user);
/* snapshot.c: refuse removing a cell whose snapshots a fork still uses (-EBUSY) */
int juno_snapshot_busy(const char *name);
int juno_cell_running(const char *name);
int juno_freeze_hold(const char *name, int *held);
extern const struct juno_backend juno_remote_backend;
int juno_ctl_connect(const char *name);
const char *juno_err_code(int err);
int juno_err_from_code(const char *code);
#define JUNO_FREEZE_MAX_MS 600000	/* a snapshot freeze is dropped after this long */
enum { CTL_STATUS = 1, CTL_STOP, CTL_KILL, CTL_EXEC, CTL_LOGS };
int juno_serve_forwarder(const juno_spec *s, juno_cell *c, int *lfds, int nl, int *cports);

#endif
