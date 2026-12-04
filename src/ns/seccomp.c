/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "ns.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/capability.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define JUNO_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define JUNO_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__riscv) && __riscv_xlen == 64
#define JUNO_AUDIT_ARCH AUDIT_ARCH_RISCV64
#elif defined(__i386__)
#define JUNO_AUDIT_ARCH AUDIT_ARCH_I386
#elif defined(__arm__)
# if defined(__ARMEB__)
#  define JUNO_AUDIT_ARCH AUDIT_ARCH_ARMEB
# else
#  define JUNO_AUDIT_ARCH AUDIT_ARCH_ARM
# endif
#elif defined(__powerpc64__)
# if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#  define JUNO_AUDIT_ARCH AUDIT_ARCH_PPC64LE
# else
#  define JUNO_AUDIT_ARCH AUDIT_ARCH_PPC64
# endif
#elif defined(__s390x__)
#define JUNO_AUDIT_ARCH AUDIT_ARCH_S390X
#elif defined(__loongarch64)
#define JUNO_AUDIT_ARCH AUDIT_ARCH_LOONGARCH64
#elif defined(__mips__) && _MIPS_SIM == _ABI64
# if defined(__MIPSEL__)
#  define JUNO_AUDIT_ARCH AUDIT_ARCH_MIPSEL64
# else
#  define JUNO_AUDIT_ARCH AUDIT_ARCH_MIPS64
# endif
#elif defined(__mips__) && _MIPS_SIM == _ABIN32
# if defined(__MIPSEL__)
#  define JUNO_AUDIT_ARCH AUDIT_ARCH_MIPSEL64N32
# else
#  define JUNO_AUDIT_ARCH AUDIT_ARCH_MIPS64N32
# endif
#elif defined(__mips__)
# if defined(__MIPSEL__)
#  define JUNO_AUDIT_ARCH AUDIT_ARCH_MIPSEL
# else
#  define JUNO_AUDIT_ARCH AUDIT_ARCH_MIPS
# endif
#else
#error "seccomp: unsupported architecture"
#endif

#define N(x) ((long)(x))
#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000
#endif
static const long deny_default[] = {
#ifdef __NR_io_uring_setup
	N(__NR_io_uring_setup),
#endif
#ifdef __NR_io_uring_enter
	N(__NR_io_uring_enter),
#endif
#ifdef __NR_io_uring_register
	N(__NR_io_uring_register),
#endif
#ifdef __NR_kcmp
	N(__NR_kcmp),
#endif
#ifdef __NR_name_to_handle_at
	N(__NR_name_to_handle_at),
#endif
#ifdef __NR_pidfd_getfd
	N(__NR_pidfd_getfd),
#endif
#ifdef __NR_process_madvise
	N(__NR_process_madvise),
#endif
#ifdef __NR_move_pages
	N(__NR_move_pages),
#endif
#ifdef __NR_mbind
	N(__NR_mbind),
#endif
#ifdef __NR_migrate_pages
	N(__NR_migrate_pages),
#endif
#ifdef __NR_set_mempolicy
	N(__NR_set_mempolicy),
#endif
#ifdef __NR_vhangup
	N(__NR_vhangup),
#endif
#ifdef __NR_syslog
	N(__NR_syslog),
#endif
#ifdef __NR_nfsservctl
	N(__NR_nfsservctl),
#endif
#ifdef __NR_uselib
	N(__NR_uselib),
#endif
#ifdef __NR_ustat
	N(__NR_ustat),
#endif
#ifdef __NR_sysfs
	N(__NR_sysfs),
#endif
#ifdef __NR__sysctl
	N(__NR__sysctl),
#endif
#ifdef __NR_fanotify_init
	N(__NR_fanotify_init),
#endif
#ifdef __NR_kexec_load
	N(__NR_kexec_load),
#endif
#ifdef __NR_kexec_file_load
	N(__NR_kexec_file_load),
#endif
#ifdef __NR_init_module
	N(__NR_init_module),
#endif
#ifdef __NR_finit_module
	N(__NR_finit_module),
#endif
#ifdef __NR_delete_module
	N(__NR_delete_module),
#endif
#ifdef __NR_bpf
	N(__NR_bpf),
#endif
#ifdef __NR_perf_event_open
	N(__NR_perf_event_open),
#endif
#ifdef __NR_add_key
	N(__NR_add_key),
#endif
#ifdef __NR_request_key
	N(__NR_request_key),
#endif
#ifdef __NR_keyctl
	N(__NR_keyctl),
#endif
#ifdef __NR_userfaultfd
	N(__NR_userfaultfd),
#endif
#ifdef __NR_open_by_handle_at
	N(__NR_open_by_handle_at),
#endif
#ifdef __NR_swapon
	N(__NR_swapon),
#endif
#ifdef __NR_swapoff
	N(__NR_swapoff),
#endif
#ifdef __NR_reboot
	N(__NR_reboot),
#endif
#ifdef __NR_settimeofday
	N(__NR_settimeofday),
#endif
#ifdef __NR_clock_settime
	N(__NR_clock_settime),
#endif
#ifdef __NR_clock_adjtime
	N(__NR_clock_adjtime),
#endif
#ifdef __NR_adjtimex
	N(__NR_adjtimex),
#endif
#ifdef __NR_iopl
	N(__NR_iopl),
#endif
#ifdef __NR_ioperm
	N(__NR_ioperm),
#endif
#ifdef __NR_acct
	N(__NR_acct),
#endif
#ifdef __NR_quotactl
	N(__NR_quotactl),
#endif
#ifdef __NR_lookup_dcookie
	N(__NR_lookup_dcookie),
#endif
};


/* allowlist profile: the syscalls a normal payload needs (Docker default-profile
 * categories), minus io_uring and everything on the deny lists above */
/* mount and identity calls: allowed when the cell may nest (an inner start needs them),
 * otherwise answered EPERM like a container without CAP_SYS_ADMIN, not ENOSYS */
/* set by ns_seccomp_apply when the cell keeps CAP_SYS_ADMIN: mounts then pass (never under strict) */
static int mount_cap;

static const long nest_native[] = {
#define M(x) N(__NR_##x),
	M(mount) M(umount2) M(pivot_root) M(chroot) M(setns) M(sethostname) M(setdomainname)
#ifdef __NR_open_tree
	M(open_tree) M(move_mount) M(fsopen) M(fsconfig) M(fsmount) M(fspick)
#endif
#ifdef __NR_mount_setattr
	M(mount_setattr)
#endif
#undef M
};

static const long allow_default[] = {
#ifdef __NR_read
	N(__NR_read),
#endif
#ifdef __NR_write
	N(__NR_write),
#endif
#ifdef __NR_close
	N(__NR_close),
#endif
#ifdef __NR_fstat
	N(__NR_fstat),
#endif
#ifdef __NR_lstat
	N(__NR_lstat),
#endif
#ifdef __NR_stat
	N(__NR_stat),
#endif
#ifdef __NR_newfstatat
	N(__NR_newfstatat),
#endif
#ifdef __NR_statx
	N(__NR_statx),
#endif
#ifdef __NR_fstatfs
	N(__NR_fstatfs),
#endif
#ifdef __NR_statfs
	N(__NR_statfs),
#endif
#ifdef __NR_open
	N(__NR_open),
#endif
#ifdef __NR_openat
	N(__NR_openat),
#endif
#ifdef __NR_lseek
	N(__NR_lseek),
#endif
#ifdef __NR_pread64
	N(__NR_pread64),
#endif
#ifdef __NR_pwrite64
	N(__NR_pwrite64),
#endif
#ifdef __NR_readv
	N(__NR_readv),
#endif
#ifdef __NR_writev
	N(__NR_writev),
#endif
#ifdef __NR_preadv
	N(__NR_preadv),
#endif
#ifdef __NR_pwritev
	N(__NR_pwritev),
#endif
#ifdef __NR_dup
	N(__NR_dup),
#endif
#ifdef __NR_dup2
	N(__NR_dup2),
#endif
#ifdef __NR_dup3
	N(__NR_dup3),
#endif
#ifdef __NR_fcntl
	N(__NR_fcntl),
#endif
#ifdef __NR_ioctl
	N(__NR_ioctl),
#endif
#ifdef __NR_fallocate
	N(__NR_fallocate),
#endif
#ifdef __NR_ftruncate
	N(__NR_ftruncate),
#endif
#ifdef __NR_truncate
	N(__NR_truncate),
#endif
#ifdef __NR_fsync
	N(__NR_fsync),
#endif
#ifdef __NR_fdatasync
	N(__NR_fdatasync),
#endif
#ifdef __NR_sync_file_range
	N(__NR_sync_file_range),
#endif
#ifdef __NR_sendfile
	N(__NR_sendfile),
#endif
#ifdef __NR_copy_file_range
	N(__NR_copy_file_range),
#endif
#ifdef __NR_flock
	N(__NR_flock),
#endif
#ifdef __NR_seccomp
	N(__NR_seccomp),	/* a filter can only narrow: lets an inner start add its own */
#endif
#ifdef __NR_chmod
	N(__NR_chmod),
#endif
#ifdef __NR_fchmodat2
	N(__NR_fchmodat2),
#endif
#ifdef __NR_fchmod
	N(__NR_fchmod),
#endif
#ifdef __NR_fchmodat
	N(__NR_fchmodat),
#endif
#ifdef __NR_chown
	N(__NR_chown),
#endif
#ifdef __NR_fchown
	N(__NR_fchown),
#endif
#ifdef __NR_fchownat
	N(__NR_fchownat),
#endif
#ifdef __NR_lchown
	N(__NR_lchown),
#endif
#ifdef __NR_umask
	N(__NR_umask),
#endif
#ifdef __NR_utime
	N(__NR_utime),
#endif
#ifdef __NR_utimes
	N(__NR_utimes),
#endif
#ifdef __NR_utimensat
	N(__NR_utimensat),
#endif
#ifdef __NR_access
	N(__NR_access),
#endif
#ifdef __NR_faccessat
	N(__NR_faccessat),
#endif
#ifdef __NR_readlink
	N(__NR_readlink),
#endif
#ifdef __NR_readlinkat
	N(__NR_readlinkat),
#endif
#ifdef __NR_getcwd
	N(__NR_getcwd),
#endif
#ifdef __NR_chdir
	N(__NR_chdir),
#endif
#ifdef __NR_fchdir
	N(__NR_fchdir),
#endif
#ifdef __NR_rename
	N(__NR_rename),
#endif
#ifdef __NR_renameat
	N(__NR_renameat),
#endif
#ifdef __NR_renameat2
	N(__NR_renameat2),
#endif
#ifdef __NR_link
	N(__NR_link),
#endif
#ifdef __NR_linkat
	N(__NR_linkat),
#endif
#ifdef __NR_symlink
	N(__NR_symlink),
#endif
#ifdef __NR_symlinkat
	N(__NR_symlinkat),
#endif
#ifdef __NR_unlink
	N(__NR_unlink),
#endif
#ifdef __NR_unlinkat
	N(__NR_unlinkat),
#endif
#ifdef __NR_mknod
	N(__NR_mknod),
#endif
#ifdef __NR_mknodat
	N(__NR_mknodat),
#endif
#ifdef __NR_mkdir
	N(__NR_mkdir),
#endif
#ifdef __NR_mkdirat
	N(__NR_mkdirat),
#endif
#ifdef __NR_rmdir
	N(__NR_rmdir),
#endif
#ifdef __NR_getdents
	N(__NR_getdents),
#endif
#ifdef __NR_getdents64
	N(__NR_getdents64),
#endif
#ifdef __NR_fadvise64
	N(__NR_fadvise64),
#endif
#ifdef __NR_close_range
	N(__NR_close_range),
#endif
#ifdef __NR_readahead
	N(__NR_readahead),
#endif
#ifdef __NR_pipe
	N(__NR_pipe),
#endif
#ifdef __NR_pipe2
	N(__NR_pipe2),
#endif
#ifdef __NR_inotify_init1
	N(__NR_inotify_init1),
#endif
#ifdef __NR_inotify_add_watch
	N(__NR_inotify_add_watch),
#endif
#ifdef __NR_inotify_rm_watch
	N(__NR_inotify_rm_watch),
#endif
#ifdef __NR_getxattr
	N(__NR_getxattr),
#endif
#ifdef __NR_lgetxattr
	N(__NR_lgetxattr),
#endif
#ifdef __NR_fgetxattr
	N(__NR_fgetxattr),
#endif
#ifdef __NR_setxattr
	N(__NR_setxattr),
#endif
#ifdef __NR_lsetxattr
	N(__NR_lsetxattr),
#endif
#ifdef __NR_fsetxattr
	N(__NR_fsetxattr),
#endif
#ifdef __NR_listxattr
	N(__NR_listxattr),
#endif
#ifdef __NR_llistxattr
	N(__NR_llistxattr),
#endif
#ifdef __NR_flistxattr
	N(__NR_flistxattr),
#endif
#ifdef __NR_removexattr
	N(__NR_removexattr),
#endif
#ifdef __NR_sync
	N(__NR_sync),
#endif
#ifdef __NR_fork
	N(__NR_fork),
#endif
#ifdef __NR_vfork
	N(__NR_vfork),
#endif
#ifdef __NR_clone
	N(__NR_clone),
#endif
#ifdef __NR_clone3
	N(__NR_clone3),
#endif
#ifdef __NR_execve
	N(__NR_execve),
#endif
#ifdef __NR_execveat
	N(__NR_execveat),
#endif
#ifdef __NR_exit
	N(__NR_exit),
#endif
#ifdef __NR_exit_group
	N(__NR_exit_group),
#endif
#ifdef __NR_wait4
	N(__NR_wait4),
#endif
#ifdef __NR_waitid
	N(__NR_waitid),
#endif
#ifdef __NR_getpid
	N(__NR_getpid),
#endif
#ifdef __NR_getppid
	N(__NR_getppid),
#endif
#ifdef __NR_gettid
	N(__NR_gettid),
#endif
#ifdef __NR_setsid
	N(__NR_setsid),
#endif
#ifdef __NR_getsid
	N(__NR_getsid),
#endif
#ifdef __NR_setpgid
	N(__NR_setpgid),
#endif
#ifdef __NR_getpgid
	N(__NR_getpgid),
#endif
#ifdef __NR_getpgrp
	N(__NR_getpgrp),
#endif
#ifdef __NR_setuid
	N(__NR_setuid),
#endif
#ifdef __NR_setgid
	N(__NR_setgid),
#endif
#ifdef __NR_setreuid
	N(__NR_setreuid),
#endif
#ifdef __NR_setregid
	N(__NR_setregid),
#endif
#ifdef __NR_setresuid
	N(__NR_setresuid),
#endif
#ifdef __NR_setresgid
	N(__NR_setresgid),
#endif
#ifdef __NR_getuid
	N(__NR_getuid),
#endif
#ifdef __NR_geteuid
	N(__NR_geteuid),
#endif
#ifdef __NR_getgid
	N(__NR_getgid),
#endif
#ifdef __NR_getegid
	N(__NR_getegid),
#endif
#ifdef __NR_getgroups
	N(__NR_getgroups),
#endif
#ifdef __NR_setgroups
	N(__NR_setgroups),
#endif
#ifdef __NR_getresuid
	N(__NR_getresuid),
#endif
#ifdef __NR_getresgid
	N(__NR_getresgid),
#endif
#ifdef __NR_capget
	N(__NR_capget),
#endif
#ifdef __NR_capset
	N(__NR_capset),
#endif
#ifdef __NR_prctl
	N(__NR_prctl),
#endif
#ifdef __NR_arch_prctl
	N(__NR_arch_prctl),
#endif
#ifdef __NR_set_tid_address
	N(__NR_set_tid_address),
#endif
#ifdef __NR_set_robust_list
	N(__NR_set_robust_list),
#endif
#ifdef __NR_get_robust_list
	N(__NR_get_robust_list),
#endif
#ifdef __NR_prlimit64
	N(__NR_prlimit64),
#endif
#ifdef __NR_getrusage
	N(__NR_getrusage),
#endif
#ifdef __NR_getrlimit
	N(__NR_getrlimit),
#endif
#ifdef __NR_setrlimit
	N(__NR_setrlimit),
#endif
#ifdef __NR_sched_yield
	N(__NR_sched_yield),
#endif
#ifdef __NR_sched_getaffinity
	N(__NR_sched_getaffinity),
#endif
#ifdef __NR_sched_setaffinity
	N(__NR_sched_setaffinity),
#endif
#ifdef __NR_sched_getparam
	N(__NR_sched_getparam),
#endif
#ifdef __NR_sched_setparam
	N(__NR_sched_setparam),
#endif
#ifdef __NR_sched_setscheduler
	N(__NR_sched_setscheduler),
#endif
#ifdef __NR_sched_getscheduler
	N(__NR_sched_getscheduler),
#endif
#ifdef __NR_sched_get_priority_max
	N(__NR_sched_get_priority_max),
#endif
#ifdef __NR_sched_get_priority_min
	N(__NR_sched_get_priority_min),
#endif
#ifdef __NR_sched_rr_get_interval
	N(__NR_sched_rr_get_interval),
#endif
#ifdef __NR_personality
	N(__NR_personality),
#endif
#ifdef __NR_unshare
	N(__NR_unshare),
#endif
#ifdef __NR_setpriority
	N(__NR_setpriority),
#endif
#ifdef __NR_getpriority
	N(__NR_getpriority),
#endif
#ifdef __NR_kill
	N(__NR_kill),
#endif
#ifdef __NR_tkill
	N(__NR_tkill),
#endif
#ifdef __NR_tgkill
	N(__NR_tgkill),
#endif
#ifdef __NR_pause
	N(__NR_pause),
#endif
#ifdef __NR_ioprio_get
	N(__NR_ioprio_get),
#endif
#ifdef __NR_ioprio_set
	N(__NR_ioprio_set),
#endif
#ifdef __NR_getcpu
	N(__NR_getcpu),
#endif
#ifdef __NR_rseq
	N(__NR_rseq),
#endif
#ifdef __NR_mmap
	N(__NR_mmap),
#endif
#ifdef __NR_mprotect
	N(__NR_mprotect),
#endif
#ifdef __NR_munmap
	N(__NR_munmap),
#endif
#ifdef __NR_mremap
	N(__NR_mremap),
#endif
#ifdef __NR_madvise
	N(__NR_madvise),
#endif
#ifdef __NR_msync
	N(__NR_msync),
#endif
#ifdef __NR_mincore
	N(__NR_mincore),
#endif
#ifdef __NR_brk
	N(__NR_brk),
#endif
#ifdef __NR_mlock
	N(__NR_mlock),
#endif
#ifdef __NR_munlock
	N(__NR_munlock),
#endif
#ifdef __NR_mlockall
	N(__NR_mlockall),
#endif
#ifdef __NR_munlockall
	N(__NR_munlockall),
#endif
#ifdef __NR_membarrier
	N(__NR_membarrier),
#endif
#ifdef __NR_rt_sigaction
	N(__NR_rt_sigaction),
#endif
#ifdef __NR_rt_sigprocmask
	N(__NR_rt_sigprocmask),
#endif
#ifdef __NR_rt_sigreturn
	N(__NR_rt_sigreturn),
#endif
#ifdef __NR_rt_sigpending
	N(__NR_rt_sigpending),
#endif
#ifdef __NR_rt_sigtimedwait
	N(__NR_rt_sigtimedwait),
#endif
#ifdef __NR_rt_sigqueueinfo
	N(__NR_rt_sigqueueinfo),
#endif
#ifdef __NR_rt_tgsigqueueinfo
	N(__NR_rt_tgsigqueueinfo),
#endif
#ifdef __NR_sigaltstack
	N(__NR_sigaltstack),
#endif
#ifdef __NR_signalfd
	N(__NR_signalfd),
#endif
#ifdef __NR_signalfd4
	N(__NR_signalfd4),
#endif
#ifdef __NR_clock_gettime
	N(__NR_clock_gettime),
#endif
#ifdef __NR_clock_getres
	N(__NR_clock_getres),
#endif
#ifdef __NR_clock_nanosleep
	N(__NR_clock_nanosleep),
#endif
#ifdef __NR_nanosleep
	N(__NR_nanosleep),
#endif
#ifdef __NR_gettimeofday
	N(__NR_gettimeofday),
#endif
#ifdef __NR_time
	N(__NR_time),
#endif
#ifdef __NR_times
	N(__NR_times),
#endif
#ifdef __NR_getitimer
	N(__NR_getitimer),
#endif
#ifdef __NR_setitimer
	N(__NR_setitimer),
#endif
#ifdef __NR_timer_create
	N(__NR_timer_create),
#endif
#ifdef __NR_timer_delete
	N(__NR_timer_delete),
#endif
#ifdef __NR_timer_gettime
	N(__NR_timer_gettime),
#endif
#ifdef __NR_timer_settime
	N(__NR_timer_settime),
#endif
#ifdef __NR_timer_getoverrun
	N(__NR_timer_getoverrun),
#endif
#ifdef __NR_timerfd_create
	N(__NR_timerfd_create),
#endif
#ifdef __NR_timerfd_gettime
	N(__NR_timerfd_gettime),
#endif
#ifdef __NR_timerfd_settime
	N(__NR_timerfd_settime),
#endif
#ifdef __NR_alarm
	N(__NR_alarm),
#endif
#ifdef __NR_socket
	N(__NR_socket),
#endif
#ifdef __NR_socketpair
	N(__NR_socketpair),
#endif
#ifdef __NR_connect
	N(__NR_connect),
#endif
#ifdef __NR_bind
	N(__NR_bind),
#endif
#ifdef __NR_listen
	N(__NR_listen),
#endif
#ifdef __NR_accept
	N(__NR_accept),
#endif
#ifdef __NR_accept4
	N(__NR_accept4),
#endif
#ifdef __NR_sendto
	N(__NR_sendto),
#endif
#ifdef __NR_sendmsg
	N(__NR_sendmsg),
#endif
#ifdef __NR_sendmmsg
	N(__NR_sendmmsg),
#endif
#ifdef __NR_recvfrom
	N(__NR_recvfrom),
#endif
#ifdef __NR_recvmsg
	N(__NR_recvmsg),
#endif
#ifdef __NR_recvmmsg
	N(__NR_recvmmsg),
#endif
#ifdef __NR_getsockname
	N(__NR_getsockname),
#endif
#ifdef __NR_getpeername
	N(__NR_getpeername),
#endif
#ifdef __NR_getsockopt
	N(__NR_getsockopt),
#endif
#ifdef __NR_setsockopt
	N(__NR_setsockopt),
#endif
#ifdef __NR_shutdown
	N(__NR_shutdown),
#endif
#ifdef __NR_poll
	N(__NR_poll),
#endif
#ifdef __NR_ppoll
	N(__NR_ppoll),
#endif
#ifdef __NR_select
	N(__NR_select),
#endif
#ifdef __NR_pselect6
	N(__NR_pselect6),
#endif
#ifdef __NR_epoll_create
	N(__NR_epoll_create),
#endif
#ifdef __NR_epoll_create1
	N(__NR_epoll_create1),
#endif
#ifdef __NR_epoll_ctl
	N(__NR_epoll_ctl),
#endif
#ifdef __NR_epoll_wait
	N(__NR_epoll_wait),
#endif
#ifdef __NR_epoll_pwait
	N(__NR_epoll_pwait),
#endif
#ifdef __NR_eventfd
	N(__NR_eventfd),
#endif
#ifdef __NR_eventfd2
	N(__NR_eventfd2),
#endif
#ifdef __NR_futex
	N(__NR_futex),
#endif
#ifdef __NR_futex_waitv
	N(__NR_futex_waitv),
#endif
#ifdef __NR_uname
	N(__NR_uname),
#endif
#ifdef __NR_sysinfo
	N(__NR_sysinfo),
#endif
#ifdef __NR_getrandom
	N(__NR_getrandom),
#endif
#ifdef __NR_memfd_create
	N(__NR_memfd_create),
#endif
/* newer calls: openat2 only adds restrictions, Landlock only narrows, pidfds stay in the cell's pid namespace */
#ifdef __NR_openat2
	N(__NR_openat2),
#endif
#ifdef __NR_faccessat2
	N(__NR_faccessat2),
#endif
#ifdef __NR_epoll_pwait2
	N(__NR_epoll_pwait2),
#endif
#ifdef __NR_pidfd_open
	N(__NR_pidfd_open),
#endif
#ifdef __NR_pidfd_send_signal
	N(__NR_pidfd_send_signal),
#endif
#ifdef __NR_landlock_create_ruleset
	N(__NR_landlock_create_ruleset),
#endif
#ifdef __NR_landlock_add_rule
	N(__NR_landlock_add_rule),
#endif
#ifdef __NR_landlock_restrict_self
	N(__NR_landlock_restrict_self),
#endif
#ifdef __NR_cachestat
	N(__NR_cachestat),
#endif
#ifdef __NR_map_shadow_stack
	N(__NR_map_shadow_stack),
#endif
#ifdef __NR_mseal
	N(__NR_mseal),
#endif
#ifdef __NR_futex_wake
	N(__NR_futex_wake),
#endif
#ifdef __NR_futex_wait
	N(__NR_futex_wait),
#endif
#ifdef __NR_futex_requeue
	N(__NR_futex_requeue),
#endif
/* 32-bit and per-arch variants of the calls above (each arch has only some) */
#ifdef __NR_set_thread_area
	N(__NR_set_thread_area),
#endif
#ifdef __NR_get_thread_area
	N(__NR_get_thread_area),
#endif
#ifdef __NR_sigreturn
	N(__NR_sigreturn),
#endif
#ifdef __NR_waitpid
	N(__NR_waitpid),
#endif
#ifdef __NR_socketcall
	N(__NR_socketcall),
#endif
#ifdef __NR_ipc
	N(__NR_ipc),
#endif
#ifdef __NR_mmap2
	N(__NR_mmap2),
#endif
#ifdef __NR_fcntl64
	N(__NR_fcntl64),
#endif
#ifdef __NR_fstat64
	N(__NR_fstat64),
#endif
#ifdef __NR_stat64
	N(__NR_stat64),
#endif
#ifdef __NR_lstat64
	N(__NR_lstat64),
#endif
#ifdef __NR_fstatat64
	N(__NR_fstatat64),
#endif
#ifdef __NR__llseek
	N(__NR__llseek),
#endif
#ifdef __NR_llseek
	N(__NR_llseek),
#endif
#ifdef __NR_statfs64
	N(__NR_statfs64),
#endif
#ifdef __NR_fstatfs64
	N(__NR_fstatfs64),
#endif
#ifdef __NR_ugetrlimit
	N(__NR_ugetrlimit),
#endif
#ifdef __NR_sendfile64
	N(__NR_sendfile64),
#endif
#ifdef __NR_truncate64
	N(__NR_truncate64),
#endif
#ifdef __NR_ftruncate64
	N(__NR_ftruncate64),
#endif
#ifdef __NR__newselect
	N(__NR__newselect),
#endif
#ifdef __NR_fadvise64_64
	N(__NR_fadvise64_64),
#endif
#ifdef __NR_arm_fadvise64_64
	N(__NR_arm_fadvise64_64),
#endif
#ifdef __NR_sync_file_range2
	N(__NR_sync_file_range2),
#endif
#ifdef __NR_arm_sync_file_range
	N(__NR_arm_sync_file_range),
#endif
#ifdef __NR_getuid32
	N(__NR_getuid32),
#endif
#ifdef __NR_getgid32
	N(__NR_getgid32),
#endif
#ifdef __NR_geteuid32
	N(__NR_geteuid32),
#endif
#ifdef __NR_getegid32
	N(__NR_getegid32),
#endif
#ifdef __NR_setuid32
	N(__NR_setuid32),
#endif
#ifdef __NR_setgid32
	N(__NR_setgid32),
#endif
#ifdef __NR_setreuid32
	N(__NR_setreuid32),
#endif
#ifdef __NR_setregid32
	N(__NR_setregid32),
#endif
#ifdef __NR_setresuid32
	N(__NR_setresuid32),
#endif
#ifdef __NR_setresgid32
	N(__NR_setresgid32),
#endif
#ifdef __NR_getresuid32
	N(__NR_getresuid32),
#endif
#ifdef __NR_getresgid32
	N(__NR_getresgid32),
#endif
#ifdef __NR_getgroups32
	N(__NR_getgroups32),
#endif
#ifdef __NR_setgroups32
	N(__NR_setgroups32),
#endif
#ifdef __NR_fchown32
	N(__NR_fchown32),
#endif
#ifdef __NR_chown32
	N(__NR_chown32),
#endif
#ifdef __NR_lchown32
	N(__NR_lchown32),
#endif
#ifdef __NR_setfsuid32
	N(__NR_setfsuid32),
#endif
#ifdef __NR_setfsgid32
	N(__NR_setfsgid32),
#endif
#ifdef __NR_clock_gettime64
	N(__NR_clock_gettime64),
#endif
#ifdef __NR_clock_getres_time64
	N(__NR_clock_getres_time64),
#endif
#ifdef __NR_clock_nanosleep_time64
	N(__NR_clock_nanosleep_time64),
#endif
#ifdef __NR_timer_gettime64
	N(__NR_timer_gettime64),
#endif
#ifdef __NR_timer_settime64
	N(__NR_timer_settime64),
#endif
#ifdef __NR_timerfd_gettime64
	N(__NR_timerfd_gettime64),
#endif
#ifdef __NR_timerfd_settime64
	N(__NR_timerfd_settime64),
#endif
#ifdef __NR_utimensat_time64
	N(__NR_utimensat_time64),
#endif
#ifdef __NR_pselect6_time64
	N(__NR_pselect6_time64),
#endif
#ifdef __NR_ppoll_time64
	N(__NR_ppoll_time64),
#endif
#ifdef __NR_recvmmsg_time64
	N(__NR_recvmmsg_time64),
#endif
#ifdef __NR_semtimedop_time64
	N(__NR_semtimedop_time64),
#endif
#ifdef __NR_rt_sigtimedwait_time64
	N(__NR_rt_sigtimedwait_time64),
#endif
#ifdef __NR_futex_time64
	N(__NR_futex_time64),
#endif
#ifdef __NR_sched_rr_get_interval_time64
	N(__NR_sched_rr_get_interval_time64),
#endif
#ifdef __NR_mq_timedsend_time64
	N(__NR_mq_timedsend_time64),
#endif
#ifdef __NR_mq_timedreceive_time64
	N(__NR_mq_timedreceive_time64),
#endif
#ifdef __NR_io_pgetevents_time64
	N(__NR_io_pgetevents_time64),
#endif
#ifdef __NR_cacheflush
	N(__NR_cacheflush),
#endif
/* arm: TLS pointer and cache flush for JITs */
#ifdef __ARM_NR_set_tls
	N(__ARM_NR_set_tls),
#endif
#ifdef __ARM_NR_cacheflush
	N(__ARM_NR_cacheflush),
#endif
/* SysV IPC: every cell has its own IPC namespace */
#ifdef __NR_shmget
	N(__NR_shmget),
#endif
#ifdef __NR_shmat
	N(__NR_shmat),
#endif
#ifdef __NR_shmdt
	N(__NR_shmdt),
#endif
#ifdef __NR_shmctl
	N(__NR_shmctl),
#endif
#ifdef __NR_semget
	N(__NR_semget),
#endif
#ifdef __NR_semop
	N(__NR_semop),
#endif
#ifdef __NR_semctl
	N(__NR_semctl),
#endif
#ifdef __NR_semtimedop
	N(__NR_semtimedop),
#endif
#ifdef __NR_msgget
	N(__NR_msgget),
#endif
#ifdef __NR_msgsnd
	N(__NR_msgsnd),
#endif
#ifdef __NR_msgrcv
	N(__NR_msgrcv),
#endif
#ifdef __NR_msgctl
	N(__NR_msgctl),
#endif
};

#ifdef __x86_64__
/* i386 numbers, hard-coded: the 64-bit headers do not carry them */
static const long deny_default_i386[] = {
	283, 128, 350, 129, 357, 336, 286, 287, 288, 374, 342, 87, 115, 88, 79, 264, 343, 124, 110, 101, 51,
	131, 253,
	425, 426, 427, 349, 341, 438, 440, 317, 274, 294, 276, 111, 103, 169, 86, 62, 135, 149, 338,
	404, 405,
};
/* i386: mount umount2 pivot_root chroot setns sethostname setdomainname, new mount API */
static const long nest_i386[] = { 21, 52, 217, 61, 346, 74, 121, 428, 429, 430, 431, 432, 433, 442 };
/* the allowlist's own i386 numbers, hard-coded the same way */
static const long allow_default_i386[] = {
	354, 3, 4, 6, 300, 383, 100, 99, 5, 295, 19, 180, 181, 145, 146, 333, 334,
	41, 63, 330, 55, 54, 324, 93, 92, 118, 148, 314, 187, 377, 143, 94, 306,
	298, 60, 320, 33, 307, 85, 305, 183, 12, 133, 38, 302, 353, 9, 303, 83,
	304, 10, 301, 14, 297, 39, 296, 40, 141, 220, 250, 436, 225, 42, 331, 332,
	292, 293, 229, 230, 231, 226, 227, 228, 232, 233, 234, 235, 36, 2, 190, 120,
	435, 11, 358, 1, 252, 114, 284, 20, 64, 224, 66, 147, 57, 132, 65, 165,
	171, 184, 185, 172, 384, 258, 311, 312, 340, 77, 76, 75, 158, 242, 241, 155,
	154, 156, 157, 159, 160, 161, 136, 310, 97, 96, 37, 238, 270, 290, 289, 318,
	386, 125, 91, 163, 219, 144, 218, 45, 150, 151, 152, 153, 375, 174, 175, 173,
	176, 177, 178, 335, 186, 327, 265, 266, 267, 162, 78, 13, 43, 105, 104, 259,
	263, 261, 260, 262, 322, 326, 325, 27, 359, 360, 362, 361, 363, 102, 364, 369,
	370, 345, 371, 372, 337, 367, 368, 365, 366, 373, 168, 309, 308, 329, 255, 256,
	319, 328, 240, 449, 122, 116, 355, 356, 140, 192, 197, 195, 196, 268, 269, 221,
	194, 193, 239, 142, 213, 214, 203, 204, 208, 210, 199, 201, 200, 202, 209, 211,
	205, 206, 198, 207, 212, 191, 8, 323,
	243, 244, 119,
	/* SysV IPC (own IPC namespace): ipc, shm*, sem*, msg* */
	117, 393, 394, 395, 396, 397, 398, 399, 400, 401, 402,
	/* the time64 calls 32-bit glibc tries first */
	403, 406, 407, 408, 409, 410, 411, 412, 413, 414, 417, 420, 421, 422, 423,
	/* openat2 faccessat2 epoll_pwait2 pidfd_open pidfd_send_signal landlock_* cachestat mseal futex_wake/wait/requeue */
	437, 439, 441, 434, 424, 444, 445, 446, 451, 462, 454, 455, 456,
};

#define I386_CLONE 120
#define I386_UNSHARE 310
#endif

/* forward-jump targets, resolved to relative offsets once the program is complete.
 * The allowlist profile keeps per-section stubs so no jump outruns its one-byte offset. */
enum {
	L_ALLOW = 1, L_EPERM, L_NOSYS, L_KILL, L_I386,
	L_NATIVE, L_ALLOW_N, L_EPERM_N, L_NOSYS_N, L_KILL_N,
	L_ALLOW_I, L_EPERM_I, L_NOSYS_I, L_COUNT
};

/* a conditional jump encodes its distance in one byte */
#define MAX_JUMP 255

/* BPF instructions that follow a syscall-number match and are skipped on a mismatch */
#define SKIP_MASK_CHECK 2	/* load arg0, test mask */
#define SKIP_PERSONALITY_CHECK 3	/* load arg0, test 0, test query value */

/* the final stubs (allow, EPERM, ENOSYS, kill) appended after every rule */
#define EPILOGUE_INSNS 4

#define X32_SYSCALL_BIT 0x40000000
#define PERSONALITY_QUERY 0xffffffffu
#define I386_NR_CLONE3 435
#define I386_NR_PERSONALITY 136

struct prog {
	struct sock_filter insn[NS_SECCOMP_MAXINS];
	unsigned char jump_true[NS_SECCOMP_MAXINS];	/* label ids, 0 = literal offset */
	unsigned char jump_false[NS_SECCOMP_MAXINS];
	int count;
};

static int emit(struct prog *prog, unsigned short code, unsigned k, int label_true, int label_false)
{
	/* keep room for the epilogue */
	if (prog->count >= NS_SECCOMP_MAXINS - (EPILOGUE_INSNS + 2))
		return -1;

	prog->insn[prog->count] = (struct sock_filter)BPF_STMT(code, k);
	prog->jump_true[prog->count] = label_true;
	prog->jump_false[prog->count] = label_false;
	prog->count++;
	return 0;
}

static int emit_load(struct prog *prog, unsigned offset)
{
	return emit(prog, BPF_LD | BPF_W | BPF_ABS, offset, 0, 0);
}

static int emit_jeq(struct prog *prog, unsigned value, int label_true, int label_false)
{
	return emit(prog, BPF_JMP | BPF_JEQ | BPF_K, value, label_true, label_false);
}

static int emit_return(struct prog *prog, unsigned action)
{
	return emit(prog, BPF_RET | BPF_K, action, 0, 0);
}

static int add_deny_list(struct prog *prog, const long *list, size_t count, int label)
{
	for (size_t i = 0; i < count; i++) {
		if (emit_jeq(prog, list[i], label, 0))
			return -1;
	}
	return 0;
}

/* if nr == sys: reject when arg0 has any bit of mask set; otherwise allow */
static int add_mask_check(struct prog *prog, long sys, unsigned mask, int l_allow, int l_deny)
{
	if (emit_jeq(prog, sys, 0, 0))
		return -1;
	prog->insn[prog->count - 1].jf = SKIP_MASK_CHECK;

	if (emit_load(prog, offsetof(struct seccomp_data, args[0])))
		return -1;
	return emit(prog, BPF_JMP | BPF_JSET | BPF_K, mask, l_deny, l_allow);
}

#define ANY_NEW_NAMESPACE (CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | \
			   CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET)

/* personality(): only 0 and the 0xffffffff query are allowed */
static int add_personality_check(struct prog *prog, long sys, int l_allow, int l_deny)
{
	if (emit_jeq(prog, sys, 0, 0))
		return -1;
	prog->insn[prog->count - 1].jf = SKIP_PERSONALITY_CHECK;

	if (emit_load(prog, offsetof(struct seccomp_data, args[0])))
		return -1;
	if (emit_jeq(prog, 0, l_allow, 0))
		return -1;
	return emit_jeq(prog, PERSONALITY_QUERY, l_allow, l_deny);
}

/* clone/unshare may not create a user namespace (any namespace under strict) without nesting */
static int add_namespace_checks(struct prog *prog, int profile, long clone_nr, long unshare_nr,
			       int l_allow, int l_deny)
{
	int strict = profile == JUNO_SECCOMP_STRICT;

	if (add_mask_check(prog, clone_nr, strict ? ANY_NEW_NAMESPACE : CLONE_NEWUSER, l_allow, l_deny))
		return -1;
	/* strict denies unshare outright */
	if (!strict && add_mask_check(prog, unshare_nr, CLONE_NEWUSER, l_allow, l_deny))
		return -1;
	return 0;
}



/* turn label ids into relative jump distances; a jump must go forward and fit in a byte */
static int resolve_jumps(struct prog *prog, const int *label_pos, int rule_count)
{
	for (int i = 0; i < rule_count; i++) {
		if (!(prog->insn[i].code & BPF_JMP))
			continue;

		if (prog->jump_true[i]) {
			int dist = label_pos[prog->jump_true[i]] - (i + 1);

			if (dist > MAX_JUMP || dist < 0)
				return -1;
			prog->insn[i].jt = dist;
		}
		if (prog->jump_false[i]) {
			int dist = label_pos[prog->jump_false[i]] - (i + 1);

			if (dist > MAX_JUMP || dist < 0)
				return -1;
			prog->insn[i].jf = dist;
		}
	}
	return 0;
}

/* --- allowlist profile: the default action is ENOSYS, only the lists pass --- */
#define ALLOW_CHUNK 200	/* a chunk's jumps must fit in one byte */

/* each chunk's entries jump onto the stub right after it, the last one skips it */
static int add_allow_list(struct prog *prog, const long *list, size_t count)
{
	for (size_t done = 0; done < count; ) {
		size_t n = count - done > ALLOW_CHUNK ? ALLOW_CHUNK : count - done;

		for (size_t i = 0; i < n; i++) {
			if (emit(prog, BPF_JMP | BPF_JEQ | BPF_K, (unsigned)list[done + i], 0, 0))
				return -1;
			prog->insn[prog->count - 1].jt = (unsigned char)(n - 1 - i);
			prog->insn[prog->count - 1].jf = (unsigned char)(i + 1 == n ? 1 : 0);
		}
		if (emit_return(prog, SECCOMP_RET_ALLOW))
			return -1;
		done += n;
	}
	return 0;
}

static int allow_native_section(struct prog *prog, int *label_pos, int nesting, int learn,
				const long *list, int list_count)
{
	int stubs = 3;	/* ALLOW, EPERM, NOSYS */

	if (emit_load(prog, offsetof(struct seccomp_data, nr)))
		return -1;
#ifdef __x86_64__
	/* x32 syscalls share the arch value but would dodge the number list */
	if (emit(prog, BPF_JMP | BPF_JSET | BPF_K, X32_SYSCALL_BIT, L_KILL_N, 0))
		return -1;
	stubs++;
#endif
	/* nesting < 0 is strict: no new namespace of any kind, no unshare */
	if (nesting <= 0) {
#ifdef __NR_clone3
		if (emit_jeq(prog, __NR_clone3, L_NOSYS_N, 0))
			return -1;
#endif
		if (nesting < 0 && emit_jeq(prog, __NR_unshare, L_EPERM_N, 0))
			return -1;
		if (add_namespace_checks(prog, nesting < 0 ? JUNO_SECCOMP_STRICT : JUNO_SECCOMP_DEFAULT,
					 __NR_clone, __NR_unshare, L_ALLOW_N, L_EPERM_N))
			return -1;
	}
#ifdef __NR_personality
	if (add_personality_check(prog, __NR_personality, L_ALLOW_N, L_EPERM_N))
		return -1;
#endif
	if (add_deny_list(prog, nest_native, sizeof nest_native / sizeof *nest_native,
			  nesting > 0 || (nesting == 0 && mount_cap) ? L_ALLOW_N : L_EPERM_N))
		return -1;
	/* learn: the deny list keeps answering ENOSYS exactly as under allowlist, so nothing
	 * the default profile denies is ever notified or continued */
	if (learn && add_deny_list(prog, deny_default, sizeof deny_default / sizeof *deny_default, L_NOSYS_N))
		return -1;
	if (emit(prog, BPF_JMP | BPF_JA, stubs, 0, 0))	/* over the stubs onto the list */
		return -1;
	label_pos[L_ALLOW_N] = prog->count;
	if (emit_return(prog, SECCOMP_RET_ALLOW))
		return -1;
	label_pos[L_EPERM_N] = prog->count;
	if (emit_return(prog, SECCOMP_RET_ERRNO | EPERM))
		return -1;
	label_pos[L_NOSYS_N] = prog->count;
	if (emit_return(prog, SECCOMP_RET_ERRNO | ENOSYS))
		return -1;
#ifdef __x86_64__
	label_pos[L_KILL_N] = prog->count;
	if (emit_return(prog, SECCOMP_RET_KILL_PROCESS))
		return -1;
#endif
	if (add_allow_list(prog, list, (size_t)list_count))
		return -1;
	/* learn: the unlisted default becomes a notification instead of ENOSYS */
	return emit_return(prog, learn ? SECCOMP_RET_USER_NOTIF : SECCOMP_RET_ERRNO | ENOSYS);
}

#ifdef __x86_64__
/* the i386 compat path gets the same checks against i386 numbers, then its own list */
static int allow_i386_section(struct prog *prog, int *label_pos, int nesting, int learn,
			      const long *list, int list_count)
{
	if (emit_load(prog, offsetof(struct seccomp_data, nr)))
		return -1;
	if (nesting <= 0) {
		if (emit_jeq(prog, I386_NR_CLONE3, L_NOSYS_I, 0))
			return -1;
		if (nesting < 0 && emit_jeq(prog, I386_UNSHARE, L_EPERM_I, 0))
			return -1;
		if (add_namespace_checks(prog, nesting < 0 ? JUNO_SECCOMP_STRICT : JUNO_SECCOMP_DEFAULT,
					 I386_CLONE, I386_UNSHARE, L_ALLOW_I, L_EPERM_I))
			return -1;
	}
	if (add_personality_check(prog, I386_NR_PERSONALITY, L_ALLOW_I, L_EPERM_I))
		return -1;
	if (add_deny_list(prog, nest_i386, sizeof nest_i386 / sizeof *nest_i386,
			  nesting > 0 || (nesting == 0 && mount_cap) ? L_ALLOW_I : L_EPERM_I))
		return -1;
	if (learn && add_deny_list(prog, deny_default_i386,
				   sizeof deny_default_i386 / sizeof *deny_default_i386, L_NOSYS_I))
		return -1;
	if (emit(prog, BPF_JMP | BPF_JA, 3, 0, 0))
		return -1;
	label_pos[L_ALLOW_I] = prog->count;
	if (emit_return(prog, SECCOMP_RET_ALLOW))
		return -1;
	label_pos[L_EPERM_I] = prog->count;
	if (emit_return(prog, SECCOMP_RET_ERRNO | EPERM))
		return -1;
	label_pos[L_NOSYS_I] = prog->count;
	if (emit_return(prog, SECCOMP_RET_ERRNO | ENOSYS))
		return -1;
	if (add_allow_list(prog, list, (size_t)list_count))
		return -1;
	return emit_return(prog, learn ? SECCOMP_RET_USER_NOTIF : SECCOMP_RET_ERRNO | ENOSYS);
}
#endif

/* The i386 section comes first, each section owns its stubs, there is no shared epilogue;
 * the dispatch never jumps across a whole section (one-byte offsets). custom: the allow
 * lists come from a file: profile (NULL lists then mean "allow nothing"). */
static int build_allowlist(int nesting, int compat32, int learn, int custom,
			   const long *nrs, int nn, const long *nrs32, int nn32,
			   struct sock_filter *out, int *out_count)
{
	struct prog prog;
	int label_pos[L_COUNT] = { 0 };
	int rule_count;

	memset(&prog, 0, sizeof prog);
#ifndef __x86_64__
	(void)nrs32;
	(void)nn32;
	if (compat32)
		return -ENOTSUP;
#endif
	if (!custom) {
		nrs = allow_default;
		nn = (int)(sizeof allow_default / sizeof *allow_default);
#ifdef __x86_64__
		nrs32 = allow_default_i386;
		nn32 = (int)(sizeof allow_default_i386 / sizeof *allow_default_i386);
#endif
	}
	if (emit_load(&prog, offsetof(struct seccomp_data, arch)))
		return -E2BIG;
#ifdef __x86_64__
	if (compat32 && emit_jeq(&prog, AUDIT_ARCH_I386, L_I386, 0))
		return -E2BIG;
#endif
	/* native: a BPF_JA (32-bit offset) to the native section, which follows the
	 * i386 section and so can be beyond a conditional jump's one-byte offset */
	if (emit_jeq(&prog, JUNO_AUDIT_ARCH, 0, 0))
		return -E2BIG;
	prog.insn[prog.count - 1].jf = 1;
	int to_native = prog.count;

	if (emit(&prog, BPF_JMP | BPF_JA, 0, 0, 0))
		return -E2BIG;
	if (emit_return(&prog, SECCOMP_RET_KILL_PROCESS))	/* foreign arch */
		return -E2BIG;
#ifdef __x86_64__
	if (compat32) {
		label_pos[L_I386] = prog.count;
		if (allow_i386_section(&prog, label_pos, nesting, learn, nrs32, nn32))
			return -E2BIG;
	}
#endif
	label_pos[L_NATIVE] = prog.count;
	prog.insn[to_native].k = (unsigned)(prog.count - (to_native + 1));
	if (allow_native_section(&prog, label_pos, nesting, learn, nrs, nn))
		return -E2BIG;

	rule_count = prog.count;
	if (resolve_jumps(&prog, label_pos, rule_count))
		return -E2BIG;
	memcpy(out, prog.insn, sizeof(struct sock_filter) * prog.count);
	*out_count = prog.count;
	return 0;
}

/* file: is the allowlist plus the names in the file, the shape learn writes */
static int merge_list(const long *base, size_t nb, const long *add, int na, long **out)
{
	long *m = malloc(sizeof(long) * (nb + (size_t)(na > 0 ? na : 0)));
	int n = 0;

	if (!m)
		return -1;
	for (size_t i = 0; i < nb; i++)
		m[n++] = base[i];
	for (int i = 0; i < na; i++) {
		int dup = 0;

		for (size_t j = 0; j < nb && !dup; j++)
			dup = base[j] == add[i];
		if (!dup)
			m[n++] = add[i];
	}
	*out = m;
	return n;
}

int ns_seccomp_build_file(const long *nrs, int nn, const long *nrs32, int nn32, int nesting,
			  int compat32, struct sock_filter *out, int *out_count)
{
	long *m = NULL, *m32 = NULL;
	int mn, mn32 = 0, rc;

	mn = merge_list(allow_default, sizeof allow_default / sizeof *allow_default, nrs, nn, &m);
	if (mn < 0)
		return -ENOMEM;
#ifdef __x86_64__
	mn32 = merge_list(allow_default_i386, sizeof allow_default_i386 / sizeof *allow_default_i386,
			  nrs32, nn32, &m32);
	if (mn32 < 0) {
		free(m);
		return -ENOMEM;
	}
#else
	(void)nrs32;
	(void)nn32;
#endif
	rc = build_allowlist(nesting, compat32, 0, 1, m, mn, m32, mn32, out, out_count);
	free(m);
	free(m32);
	return rc;
}

int ns_seccomp_build(int profile, int nesting, int compat32, struct sock_filter *out, int *out_count)
{
#ifndef __x86_64__
	if (compat32)
		return -ENOTSUP;
#endif
	if (profile == JUNO_SECCOMP_FILE)	/* no extra names: the plain allowlist */
		return ns_seccomp_build_file(NULL, 0, NULL, 0, nesting, compat32, out, out_count);
	/* every profile is the allowlist; strict never nests and denies all new namespaces */
	return build_allowlist(profile == JUNO_SECCOMP_STRICT ? -1 : nesting, compat32,
			       profile == JUNO_SECCOMP_LEARN, 0, NULL, 0, NULL, 0, out, out_count);
}

/* --- denylist and abi profiles: EPERM for a short list, everything else allowed --- */
#ifndef TIOCSTI
#define TIOCSTI 0x5412
#endif
#ifndef TIOCLINUX
#define TIOCLINUX 0x541C
#endif
#define DENY_STMT(code, k) ((struct sock_filter)BPF_STMT((code), (k)))
#define DENY_JEQ(k) ((struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (k), 0, 0))

static const long deny_extra[] = {
#ifdef __NR_process_vm_readv
	N(__NR_process_vm_readv), N(__NR_process_vm_writev),
#endif
};

static void deny_patch(struct sock_filter *f, unsigned at, unsigned target, int on_true)
{
	if (on_true)
		f[at].jt = (unsigned char)(target - at - 1);
	else
		f[at].jf = (unsigned char)(target - at - 1);
}

/* one ABI: [x32 kill] [list -> EPERM] [ioctl TIOCSTI/TIOCLINUX -> EPERM] allow; EPERM; [kill] */
static unsigned deny_block(struct sock_filter *f, unsigned n, const long *a, size_t na, const long *b,
	size_t nb, long ioctl_nr, int filter, int x32)
{
	unsigned first, ioctl_at = 0, allow, deny, x32_at = 0, list_end;

	f[n++] = DENY_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
	if (x32) {
		x32_at = n;
		f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, X32_SYSCALL_BIT, 0, 0);
	}
	first = n;
	for (size_t i = 0; filter && i < na + nb; i++)
		f[n++] = DENY_JEQ((unsigned)(i < na ? a[i] : b[i - na]));
	list_end = n;
	if (filter) {
		ioctl_at = n;
		f[n++] = DENY_JEQ((unsigned)ioctl_nr);
		f[n++] = DENY_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
		f[n++] = DENY_JEQ(TIOCSTI);
		f[n++] = DENY_JEQ(TIOCLINUX);
	}
	allow = n;
	f[n++] = DENY_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
	deny = n;
	f[n++] = DENY_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
	if (x32) {
		deny_patch(f, x32_at, n, 1);
		f[n++] = DENY_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
	}
	for (unsigned i = first; i < list_end; i++)
		deny_patch(f, i, deny, 1);
	if (filter) {
		deny_patch(f, ioctl_at, allow, 0);
		deny_patch(f, ioctl_at + 2, deny, 1);
		deny_patch(f, ioctl_at + 3, deny, 1);
	}
	return n;
}

int ns_seccomp_build_deny(int filter, int compat32, struct sock_filter *f, int *count)
{
	unsigned n = 0, native_at, i386_at = 0, native;
	size_t nd = sizeof deny_default / sizeof *deny_default, ne = sizeof deny_extra / sizeof *deny_extra;

	if (2 * (nd + ne + 16) + 8 > NS_SECCOMP_MAXINS)
		return -E2BIG;
#ifndef __x86_64__
	if (compat32)
		return -ENOTSUP;
#endif
	f[n++] = DENY_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
	native_at = n;
	f[n++] = DENY_JEQ(JUNO_AUDIT_ARCH);
	if (compat32) {
		i386_at = n;
		f[n++] = DENY_JEQ(AUDIT_ARCH_I386);
	}
	f[n++] = DENY_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);	/* foreign ABI */
	native = n;
	deny_patch(f, native_at, native, 1);
#ifdef __x86_64__
	n = deny_block(f, n, deny_default, nd, deny_extra, ne, __NR_ioctl, filter, 1);
	if (compat32) {
		static const long extra32[] = { 347, 348 };	/* process_vm_readv/writev */

		deny_patch(f, i386_at, n, 1);
		n = deny_block(f, n, deny_default_i386, sizeof deny_default_i386 / sizeof *deny_default_i386,
			       extra32, 2, 54, filter, 0);
	}
#else
	(void)i386_at;
	n = deny_block(f, n, deny_default, nd, deny_extra, ne, __NR_ioctl, filter, 0);
#endif
	*count = (int)n;
	return 0;
}

int ns_seccomp_apply(struct ns_ctx *c)
{
	const juno_spec *s = c->spec;
	struct sock_filter insns[NS_SECCOMP_MAXINS];
	int count = 0;
	int err;

	if (s->seccomp == JUNO_SECCOMP_OFF)
		return 0;

	mount_cap = !!(s->keepcaps & (1ULL << CAP_SYS_ADMIN)) || s->mount_ok;
	if (s->seccomp == JUNO_SECCOMP_DENYLIST || s->seccomp == JUNO_SECCOMP_ABI)
		err = ns_seccomp_build_deny(s->seccomp == JUNO_SECCOMP_DENYLIST, s->compat32, insns, &count);
	else
	if (s->seccomp == JUNO_SECCOMP_FILE)
		err = ns_seccomp_build_file(s->seccomp_nrs, s->seccomp_nn, s->seccomp_nrs32,
					    s->seccomp_nn32, s->nesting, s->compat32, insns, &count);
	else
		err = ns_seccomp_build(s->seccomp, s->nesting, s->compat32, insns, &count);
	if (err)
		return err;

	struct sock_fprog fprog = { .len = count, .filter = insns };

	if (s->seccomp != JUNO_SECCOMP_LEARN) {
		if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &fprog) < 0)
			return -errno;
		return 0;
	}
	/* learn: hand the listener to the supervising process, then drop it in the cell */
	int listener = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER,
			       &fprog);

	if (listener < 0)
		return -errno;
	if (c->learnfd < 0 || ns_send_fd(c->learnfd, listener) < 0) {
		int saved = errno;

		close(listener);
		return -(saved ? saved : EIO);
	}
	close(listener);
	close(c->learnfd);
	c->learnfd = -1;
	return 0;
}

/* --- syscall names for the learn output and file: profiles --- */
struct sc_name { long nr; const char *name; };

#include "sc_names.inc"

static const char *sc_name_of(long nr)
{
	for (size_t i = 0; i < sizeof sc_names / sizeof *sc_names; i++)
		if (sc_names[i].nr == nr)
			return sc_names[i].name;
	return NULL;
}

static int sc_deny_nr(long nr, int compat)
{
	if (compat) {
#ifdef __x86_64__
		for (size_t i = 0; i < sizeof deny_default_i386 / sizeof *deny_default_i386; i++)
			if (deny_default_i386[i] == nr)
				return 1;
#endif
		return 0;
	}
	for (size_t i = 0; i < sizeof deny_default / sizeof *deny_default; i++)
		if (deny_default[i] == nr)
			return 1;
	return 0;
}

static int list_add(long **list, int *count, int *cap, long nr)
{
	for (int i = 0; i < *count; i++)
		if ((*list)[i] == nr)
			return 0;
	if (*count == *cap) {
		int ncap = *cap ? *cap * 2 : 64;
		long *grown = realloc(*list, sizeof(long) * (size_t)ncap);

		if (!grown)
			return -1;
		*list = grown;
		*cap = ncap;
	}
	(*list)[(*count)++] = nr;
	return 0;
}

/* file: profile list: a name known to sc_names, a bare number, i386:NAME/NUMBER for the
 * compat arch; # comments and blank lines ignored. Deny-list entries are refused. */
int ns_seccomp_parse(const char *path, long **out_nrs, int *out_nn, long **out_nrs32, int *out_nn32,
		     char *why, size_t wlen)
{
	FILE *fp = fopen(path, "re");
	long *nrs = NULL, *nrs32 = NULL;
	int nn = 0, nn32 = 0, cap = 0, cap32 = 0, lineno = 0, rc = -EINVAL;
	char line[256];

	if (!fp) {
		snprintf(why, wlen, "cannot read %s: %s", path, strerror(errno));
		return -EINVAL;
	}
	while (fgets(line, sizeof line, fp)) {
		char *p = line, *end;
		int compat = 0;
		long nr = -1;

		lineno++;
		while (isspace((unsigned char)*p))
			p++;
		if ((end = strchr(p, '#')))
			*end = 0;
		end = p + strlen(p);
		while (end > p && isspace((unsigned char)end[-1]))
			*--end = 0;
		if (!*p)
			continue;
		if (!strncmp(p, "i386:", 5)) {
			compat = 1;
			p += 5;
		}
		if (*p && strspn(p, "0123456789") == strlen(p)) {
			nr = strtol(p, NULL, 10);
			if (nr > 0xffff)
				nr = -1;
		} else if (!compat) {
			for (size_t i = 0; i < sizeof sc_names / sizeof *sc_names; i++)
				if (!strcmp(sc_names[i].name, p)) {
					nr = sc_names[i].nr;
					break;
				}
		}
		if (nr < 0) {
			snprintf(why, wlen, "%s:%d: '%s': unknown syscall", path, lineno, p);
			goto out;
		}
		if (sc_deny_nr(nr, compat)) {
			snprintf(why, wlen, "%s:%d: '%s': on the default deny list", path, lineno, p);
			goto out;
		}
		if (compat ? list_add(&nrs32, &nn32, &cap32, nr) : list_add(&nrs, &nn, &cap, nr)) {
			snprintf(why, wlen, "%s: out of memory", path);
			rc = -ENOMEM;
			goto out;
		}
	}
	*out_nrs = nrs;
	*out_nn = nn;
	*out_nrs32 = nrs32;
	*out_nn32 = nn32;
	rc = 0;
out:
	fclose(fp);
	if (rc) {
		free(nrs);
		free(nrs32);
	}
	return rc;
}

#define LEARN_MAX 4096	/* distinct (arch, nr) recorded; further ones are dropped */

/* answer the next queued notification with CONTINUE; records (arch, nr) when seen != NULL.
 * Returns 0 or -1 when the queue is gone (the filtered processes have exited). */
static int notif_once(int listener, unsigned long long *seen, int *nseen)
{
	struct seccomp_notif req;
	struct seccomp_notif_resp resp;

	for (;;) {
		memset(&req, 0, sizeof req);
		if (ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &req) == 0)
			break;
		if (errno != EINTR)
			return -1;
	}
	if (seen && *nseen < LEARN_MAX) {
		unsigned long long key = (unsigned long long)req.data.arch << 32 | (unsigned)req.data.nr;
		int i;

		for (i = 0; i < *nseen && seen[i] != key; i++)
			;
		if (i == *nseen)
			seen[(*nseen)++] = key;
	}
	memset(&resp, 0, sizeof resp);
	resp.id = req.id;
	resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
	if (ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &resp) < 0 && errno == EINTR)
		ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
	return 0;
}

int ns_seccomp_answer(int listener)
{
	return notif_once(listener, NULL, NULL);
}

/* Serve a learn cell's listener until the filter is gone, then write the learned names
 * (sorted, one per line, i386: prefixed, a bare number when no name is known) to outpath,
 * or to stderr when the cell has no data dir. Only lock-free calls: this runs in a forked
 * child of a possibly threaded process. */
void ns_seccomp_learn_loop(int listener, const char *outpath)
{
	static unsigned long long seen[LEARN_MAX];
	static char lines[LEARN_MAX][40];
	int nseen = 0, fd;

	while (notif_once(listener, seen, &nseen) == 0)
		;
	for (int i = 0; i < nseen; i++) {
		unsigned arch = (unsigned)(seen[i] >> 32), nr = (unsigned)seen[i];
		const char *name = arch == JUNO_AUDIT_ARCH ? sc_name_of(nr) : NULL;
		char *dst = lines[i];
		size_t n = 0;

		if (arch == AUDIT_ARCH_I386) {
			memcpy(dst, "i386:", 5);
			n = 5;
		}
		if (name) {
			size_t len = strlen(name);

			memcpy(dst + n, name, len);
			n += len;
		} else {
			char digits[10];
			int nd = 0;

			do {
				digits[nd++] = (char)('0' + nr % 10);
				nr /= 10;
			} while (nr);
			while (nd)
				dst[n++] = digits[--nd];
		}
		dst[n++] = '\n';
		dst[n] = 0;
	}
	/* insertion sort: qsort may take a malloc lock this child never released */
	for (int i = 1; i < nseen; i++) {
		char key[40];
		int j;

		memcpy(key, lines[i], sizeof key);
		for (j = i - 1; j >= 0 && strcmp(lines[j], key) > 0; j--)
			memcpy(lines[j + 1], lines[j], sizeof key);
		memcpy(lines[j + 1], key, sizeof key);
	}
	fd = outpath ? open(outpath, O_WRONLY | O_CREAT | O_TRUNC, 0644) : STDERR_FILENO;
	if (fd < 0)
		fd = STDERR_FILENO;
	for (int i = 0; i < nseen; i++) {
		ssize_t len = (ssize_t)strlen(lines[i]);

		if (write(fd, lines[i], (size_t)len) != len)
			break;
	}
	if (fd != STDERR_FILENO)
		close(fd);
	close(listener);
}
