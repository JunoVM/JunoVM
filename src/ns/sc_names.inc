/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
static const struct sc_name sc_names[] = {
	{ N(__NR_io_uring_setup), "io_uring_setup" },
	{ N(__NR_io_uring_enter), "io_uring_enter" },
	{ N(__NR_io_uring_register), "io_uring_register" },
	{ N(__NR_kcmp), "kcmp" },
	{ N(__NR_name_to_handle_at), "name_to_handle_at" },
	{ N(__NR_pidfd_getfd), "pidfd_getfd" },
	{ N(__NR_process_madvise), "process_madvise" },
	{ N(__NR_move_pages), "move_pages" },
	{ N(__NR_mbind), "mbind" },
	{ N(__NR_migrate_pages), "migrate_pages" },
	{ N(__NR_set_mempolicy), "set_mempolicy" },
	{ N(__NR_vhangup), "vhangup" },
	{ N(__NR_syslog), "syslog" },
	{ N(__NR_nfsservctl), "nfsservctl" },
#ifdef __NR_uselib
	{ N(__NR_uselib), "uselib" },
#endif
#ifdef __NR_ustat
	{ N(__NR_ustat), "ustat" },
#endif
#ifdef __NR_sysfs
	{ N(__NR_sysfs), "sysfs" },
#endif
#ifdef __NR__sysctl
	{ N(__NR__sysctl), "_sysctl" },
#endif
	{ N(__NR_fanotify_init), "fanotify_init" },
	{ N(__NR_kexec_load), "kexec_load" },
#ifdef __NR_kexec_file_load
	{ N(__NR_kexec_file_load), "kexec_file_load" },
#endif
	{ N(__NR_init_module), "init_module" },
	{ N(__NR_finit_module), "finit_module" },
	{ N(__NR_delete_module), "delete_module" },
	{ N(__NR_bpf), "bpf" },
	{ N(__NR_perf_event_open), "perf_event_open" },
	{ N(__NR_add_key), "add_key" },
	{ N(__NR_request_key), "request_key" },
	{ N(__NR_keyctl), "keyctl" },
	{ N(__NR_userfaultfd), "userfaultfd" },
	{ N(__NR_open_by_handle_at), "open_by_handle_at" },
	{ N(__NR_swapon), "swapon" },
	{ N(__NR_swapoff), "swapoff" },
	{ N(__NR_reboot), "reboot" },
	{ N(__NR_settimeofday), "settimeofday" },
	{ N(__NR_clock_settime), "clock_settime" },
	{ N(__NR_clock_adjtime), "clock_adjtime" },
	{ N(__NR_adjtimex), "adjtimex" },
#ifdef __NR_iopl
	{ N(__NR_iopl), "iopl" },
#endif
#ifdef __NR_ioperm
	{ N(__NR_ioperm), "ioperm" },
#endif
	{ N(__NR_acct), "acct" },
	{ N(__NR_quotactl), "quotactl" },
	{ N(__NR_lookup_dcookie), "lookup_dcookie" },
	{ N(__NR_unshare), "unshare" },
	{ N(__NR_mount), "mount" },
	{ N(__NR_umount2), "umount2" },
	{ N(__NR_pivot_root), "pivot_root" },
	{ N(__NR_chroot), "chroot" },
	{ N(__NR_move_mount), "move_mount" },
	{ N(__NR_open_tree), "open_tree" },
	{ N(__NR_fsopen), "fsopen" },
	{ N(__NR_fsconfig), "fsconfig" },
	{ N(__NR_fsmount), "fsmount" },
	{ N(__NR_fspick), "fspick" },
	{ N(__NR_mount_setattr), "mount_setattr" },
	{ N(__NR_ptrace), "ptrace" },
	{ N(__NR_process_vm_readv), "process_vm_readv" },
	{ N(__NR_process_vm_writev), "process_vm_writev" },
	{ N(__NR_setns), "setns" },
	{ N(__NR_sethostname), "sethostname" },
	{ N(__NR_setdomainname), "setdomainname" },
	{ N(__NR_read), "read" },
	{ N(__NR_write), "write" },
	{ N(__NR_close), "close" },
	{ N(__NR_fstat), "fstat" },
#ifdef __NR_lstat
	{ N(__NR_lstat), "lstat" },
#endif
#ifdef __NR_stat
	{ N(__NR_stat), "stat" },
#endif
#ifdef __NR_newfstatat
	{ N(__NR_newfstatat), "newfstatat" },
#endif
	{ N(__NR_statx), "statx" },
	{ N(__NR_fstatfs), "fstatfs" },
	{ N(__NR_statfs), "statfs" },
#ifdef __NR_open
	{ N(__NR_open), "open" },
#endif
	{ N(__NR_openat), "openat" },
	{ N(__NR_lseek), "lseek" },
	{ N(__NR_pread64), "pread64" },
	{ N(__NR_pwrite64), "pwrite64" },
	{ N(__NR_readv), "readv" },
	{ N(__NR_writev), "writev" },
	{ N(__NR_preadv), "preadv" },
	{ N(__NR_pwritev), "pwritev" },
	{ N(__NR_dup), "dup" },
#ifdef __NR_dup2
	{ N(__NR_dup2), "dup2" },
#endif
	{ N(__NR_dup3), "dup3" },
	{ N(__NR_fcntl), "fcntl" },
	{ N(__NR_ioctl), "ioctl" },
	{ N(__NR_fallocate), "fallocate" },
	{ N(__NR_ftruncate), "ftruncate" },
	{ N(__NR_truncate), "truncate" },
	{ N(__NR_fsync), "fsync" },
	{ N(__NR_fdatasync), "fdatasync" },
	{ N(__NR_sync_file_range), "sync_file_range" },
	{ N(__NR_sendfile), "sendfile" },
	{ N(__NR_copy_file_range), "copy_file_range" },
	{ N(__NR_flock), "flock" },
	{ N(__NR_fchmod), "fchmod" },
	{ N(__NR_fchmodat), "fchmodat" },
#ifdef __NR_chown
	{ N(__NR_chown), "chown" },
#endif
	{ N(__NR_fchown), "fchown" },
	{ N(__NR_fchownat), "fchownat" },
#ifdef __NR_lchown
	{ N(__NR_lchown), "lchown" },
#endif
	{ N(__NR_umask), "umask" },
#ifdef __NR_utime
	{ N(__NR_utime), "utime" },
#endif
#ifdef __NR_utimes
	{ N(__NR_utimes), "utimes" },
#endif
	{ N(__NR_utimensat), "utimensat" },
#ifdef __NR_access
	{ N(__NR_access), "access" },
#endif
	{ N(__NR_faccessat), "faccessat" },
#ifdef __NR_readlink
	{ N(__NR_readlink), "readlink" },
#endif
	{ N(__NR_readlinkat), "readlinkat" },
	{ N(__NR_getcwd), "getcwd" },
	{ N(__NR_chdir), "chdir" },
	{ N(__NR_fchdir), "fchdir" },
#ifdef __NR_rename
	{ N(__NR_rename), "rename" },
#endif
#ifdef __NR_renameat
	{ N(__NR_renameat), "renameat" },
#endif
	{ N(__NR_renameat2), "renameat2" },
#ifdef __NR_link
	{ N(__NR_link), "link" },
#endif
	{ N(__NR_linkat), "linkat" },
#ifdef __NR_symlink
	{ N(__NR_symlink), "symlink" },
#endif
	{ N(__NR_symlinkat), "symlinkat" },
#ifdef __NR_unlink
	{ N(__NR_unlink), "unlink" },
#endif
	{ N(__NR_unlinkat), "unlinkat" },
#ifdef __NR_mknod
	{ N(__NR_mknod), "mknod" },
#endif
	{ N(__NR_mknodat), "mknodat" },
#ifdef __NR_mkdir
	{ N(__NR_mkdir), "mkdir" },
#endif
	{ N(__NR_mkdirat), "mkdirat" },
#ifdef __NR_rmdir
	{ N(__NR_rmdir), "rmdir" },
#endif
#ifdef __NR_getdents
	{ N(__NR_getdents), "getdents" },
#endif
	{ N(__NR_getdents64), "getdents64" },
	{ N(__NR_fadvise64), "fadvise64" },
	{ N(__NR_close_range), "close_range" },
	{ N(__NR_readahead), "readahead" },
#ifdef __NR_pipe
	{ N(__NR_pipe), "pipe" },
#endif
	{ N(__NR_pipe2), "pipe2" },
	{ N(__NR_inotify_init1), "inotify_init1" },
	{ N(__NR_inotify_add_watch), "inotify_add_watch" },
	{ N(__NR_inotify_rm_watch), "inotify_rm_watch" },
	{ N(__NR_getxattr), "getxattr" },
	{ N(__NR_lgetxattr), "lgetxattr" },
	{ N(__NR_fgetxattr), "fgetxattr" },
	{ N(__NR_setxattr), "setxattr" },
	{ N(__NR_lsetxattr), "lsetxattr" },
	{ N(__NR_fsetxattr), "fsetxattr" },
	{ N(__NR_listxattr), "listxattr" },
	{ N(__NR_llistxattr), "llistxattr" },
	{ N(__NR_flistxattr), "flistxattr" },
	{ N(__NR_removexattr), "removexattr" },
	{ N(__NR_sync), "sync" },
#ifdef __NR_fork
	{ N(__NR_fork), "fork" },
#endif
#ifdef __NR_vfork
	{ N(__NR_vfork), "vfork" },
#endif
	{ N(__NR_clone), "clone" },
	{ N(__NR_clone3), "clone3" },
	{ N(__NR_execve), "execve" },
	{ N(__NR_execveat), "execveat" },
	{ N(__NR_exit), "exit" },
	{ N(__NR_exit_group), "exit_group" },
	{ N(__NR_wait4), "wait4" },
	{ N(__NR_waitid), "waitid" },
	{ N(__NR_getpid), "getpid" },
	{ N(__NR_getppid), "getppid" },
	{ N(__NR_gettid), "gettid" },
	{ N(__NR_setsid), "setsid" },
	{ N(__NR_getsid), "getsid" },
	{ N(__NR_setpgid), "setpgid" },
	{ N(__NR_getpgid), "getpgid" },
#ifdef __NR_getpgrp
	{ N(__NR_getpgrp), "getpgrp" },
#endif
	{ N(__NR_setuid), "setuid" },
	{ N(__NR_setgid), "setgid" },
	{ N(__NR_setreuid), "setreuid" },
	{ N(__NR_setregid), "setregid" },
	{ N(__NR_setresuid), "setresuid" },
	{ N(__NR_setresgid), "setresgid" },
	{ N(__NR_getuid), "getuid" },
	{ N(__NR_geteuid), "geteuid" },
	{ N(__NR_getgid), "getgid" },
	{ N(__NR_getegid), "getegid" },
	{ N(__NR_getgroups), "getgroups" },
	{ N(__NR_setgroups), "setgroups" },
	{ N(__NR_getresuid), "getresuid" },
	{ N(__NR_getresgid), "getresgid" },
	{ N(__NR_capget), "capget" },
	{ N(__NR_capset), "capset" },
	{ N(__NR_prctl), "prctl" },
#ifdef __NR_arch_prctl
	{ N(__NR_arch_prctl), "arch_prctl" },
#endif
	{ N(__NR_set_tid_address), "set_tid_address" },
	{ N(__NR_set_robust_list), "set_robust_list" },
	{ N(__NR_get_robust_list), "get_robust_list" },
	{ N(__NR_prlimit64), "prlimit64" },
	{ N(__NR_getrusage), "getrusage" },
	{ N(__NR_getrlimit), "getrlimit" },
	{ N(__NR_setrlimit), "setrlimit" },
	{ N(__NR_sched_yield), "sched_yield" },
	{ N(__NR_sched_getaffinity), "sched_getaffinity" },
	{ N(__NR_sched_setaffinity), "sched_setaffinity" },
	{ N(__NR_sched_getparam), "sched_getparam" },
	{ N(__NR_sched_setparam), "sched_setparam" },
	{ N(__NR_sched_setscheduler), "sched_setscheduler" },
	{ N(__NR_sched_getscheduler), "sched_getscheduler" },
	{ N(__NR_sched_get_priority_max), "sched_get_priority_max" },
	{ N(__NR_sched_get_priority_min), "sched_get_priority_min" },
	{ N(__NR_sched_rr_get_interval), "sched_rr_get_interval" },
	{ N(__NR_personality), "personality" },
	{ N(__NR_setpriority), "setpriority" },
	{ N(__NR_getpriority), "getpriority" },
	{ N(__NR_kill), "kill" },
	{ N(__NR_tkill), "tkill" },
	{ N(__NR_tgkill), "tgkill" },
#ifdef __NR_pause
	{ N(__NR_pause), "pause" },
#endif
	{ N(__NR_ioprio_get), "ioprio_get" },
	{ N(__NR_ioprio_set), "ioprio_set" },
	{ N(__NR_getcpu), "getcpu" },
	{ N(__NR_rseq), "rseq" },
	{ N(__NR_mmap), "mmap" },
	{ N(__NR_mprotect), "mprotect" },
	{ N(__NR_munmap), "munmap" },
	{ N(__NR_mremap), "mremap" },
	{ N(__NR_madvise), "madvise" },
	{ N(__NR_msync), "msync" },
	{ N(__NR_mincore), "mincore" },
	{ N(__NR_brk), "brk" },
	{ N(__NR_mlock), "mlock" },
	{ N(__NR_munlock), "munlock" },
	{ N(__NR_mlockall), "mlockall" },
	{ N(__NR_munlockall), "munlockall" },
	{ N(__NR_membarrier), "membarrier" },
	{ N(__NR_rt_sigaction), "rt_sigaction" },
	{ N(__NR_rt_sigprocmask), "rt_sigprocmask" },
	{ N(__NR_rt_sigreturn), "rt_sigreturn" },
	{ N(__NR_rt_sigpending), "rt_sigpending" },
	{ N(__NR_rt_sigtimedwait), "rt_sigtimedwait" },
	{ N(__NR_rt_sigqueueinfo), "rt_sigqueueinfo" },
	{ N(__NR_rt_tgsigqueueinfo), "rt_tgsigqueueinfo" },
	{ N(__NR_sigaltstack), "sigaltstack" },
#ifdef __NR_signalfd
	{ N(__NR_signalfd), "signalfd" },
#endif
	{ N(__NR_signalfd4), "signalfd4" },
	{ N(__NR_clock_gettime), "clock_gettime" },
	{ N(__NR_clock_getres), "clock_getres" },
	{ N(__NR_clock_nanosleep), "clock_nanosleep" },
	{ N(__NR_nanosleep), "nanosleep" },
	{ N(__NR_gettimeofday), "gettimeofday" },
#ifdef __NR_time
	{ N(__NR_time), "time" },
#endif
	{ N(__NR_times), "times" },
	{ N(__NR_getitimer), "getitimer" },
	{ N(__NR_setitimer), "setitimer" },
	{ N(__NR_timer_create), "timer_create" },
	{ N(__NR_timer_delete), "timer_delete" },
	{ N(__NR_timer_gettime), "timer_gettime" },
	{ N(__NR_timer_settime), "timer_settime" },
	{ N(__NR_timer_getoverrun), "timer_getoverrun" },
	{ N(__NR_timerfd_create), "timerfd_create" },
	{ N(__NR_timerfd_gettime), "timerfd_gettime" },
	{ N(__NR_timerfd_settime), "timerfd_settime" },
#ifdef __NR_alarm
	{ N(__NR_alarm), "alarm" },
#endif
	{ N(__NR_socket), "socket" },
	{ N(__NR_socketpair), "socketpair" },
	{ N(__NR_connect), "connect" },
	{ N(__NR_bind), "bind" },
	{ N(__NR_listen), "listen" },
	{ N(__NR_accept), "accept" },
	{ N(__NR_accept4), "accept4" },
	{ N(__NR_sendto), "sendto" },
	{ N(__NR_sendmsg), "sendmsg" },
	{ N(__NR_sendmmsg), "sendmmsg" },
	{ N(__NR_recvfrom), "recvfrom" },
	{ N(__NR_recvmsg), "recvmsg" },
	{ N(__NR_recvmmsg), "recvmmsg" },
	{ N(__NR_getsockname), "getsockname" },
	{ N(__NR_getpeername), "getpeername" },
	{ N(__NR_getsockopt), "getsockopt" },
	{ N(__NR_setsockopt), "setsockopt" },
	{ N(__NR_shutdown), "shutdown" },
#ifdef __NR_poll
	{ N(__NR_poll), "poll" },
#endif
	{ N(__NR_ppoll), "ppoll" },
#ifdef __NR_select
	{ N(__NR_select), "select" },
#endif
	{ N(__NR_pselect6), "pselect6" },
#ifdef __NR_epoll_create
	{ N(__NR_epoll_create), "epoll_create" },
#endif
	{ N(__NR_epoll_create1), "epoll_create1" },
	{ N(__NR_epoll_ctl), "epoll_ctl" },
#ifdef __NR_epoll_wait
	{ N(__NR_epoll_wait), "epoll_wait" },
#endif
	{ N(__NR_epoll_pwait), "epoll_pwait" },
#ifdef __NR_eventfd
	{ N(__NR_eventfd), "eventfd" },
#endif
	{ N(__NR_eventfd2), "eventfd2" },
	{ N(__NR_futex), "futex" },
	{ N(__NR_futex_waitv), "futex_waitv" },
	{ N(__NR_uname), "uname" },
	{ N(__NR_sysinfo), "sysinfo" },
	{ N(__NR_getrandom), "getrandom" },
	{ N(__NR_memfd_create), "memfd_create" },
};
