/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
static const struct sc_name sc_names[] = {
#ifdef __NR_syncfs
	{ N(__NR_syncfs), "syncfs" },
#endif
#ifdef __NR_preadv2
	{ N(__NR_preadv2), "preadv2" },
#endif
#ifdef __NR_pwritev2
	{ N(__NR_pwritev2), "pwritev2" },
#endif
#ifdef __NR_io_uring_setup
	{ N(__NR_io_uring_setup), "io_uring_setup" },
#endif
#ifdef __NR_io_uring_enter
	{ N(__NR_io_uring_enter), "io_uring_enter" },
#endif
#ifdef __NR_io_uring_register
	{ N(__NR_io_uring_register), "io_uring_register" },
#endif
#ifdef __NR_kcmp
	{ N(__NR_kcmp), "kcmp" },
#endif
#ifdef __NR_name_to_handle_at
	{ N(__NR_name_to_handle_at), "name_to_handle_at" },
#endif
#ifdef __NR_pidfd_getfd
	{ N(__NR_pidfd_getfd), "pidfd_getfd" },
#endif
#ifdef __NR_process_madvise
	{ N(__NR_process_madvise), "process_madvise" },
#endif
#ifdef __NR_move_pages
	{ N(__NR_move_pages), "move_pages" },
#endif
#ifdef __NR_mbind
	{ N(__NR_mbind), "mbind" },
#endif
#ifdef __NR_migrate_pages
	{ N(__NR_migrate_pages), "migrate_pages" },
#endif
#ifdef __NR_set_mempolicy
	{ N(__NR_set_mempolicy), "set_mempolicy" },
#endif
#ifdef __NR_vhangup
	{ N(__NR_vhangup), "vhangup" },
#endif
#ifdef __NR_syslog
	{ N(__NR_syslog), "syslog" },
#endif
#ifdef __NR_nfsservctl
	{ N(__NR_nfsservctl), "nfsservctl" },
#endif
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
#ifdef __NR_fanotify_init
	{ N(__NR_fanotify_init), "fanotify_init" },
#endif
#ifdef __NR_kexec_load
	{ N(__NR_kexec_load), "kexec_load" },
#endif
#ifdef __NR_kexec_file_load
	{ N(__NR_kexec_file_load), "kexec_file_load" },
#endif
#ifdef __NR_init_module
	{ N(__NR_init_module), "init_module" },
#endif
#ifdef __NR_finit_module
	{ N(__NR_finit_module), "finit_module" },
#endif
#ifdef __NR_delete_module
	{ N(__NR_delete_module), "delete_module" },
#endif
#ifdef __NR_bpf
	{ N(__NR_bpf), "bpf" },
#endif
#ifdef __NR_perf_event_open
	{ N(__NR_perf_event_open), "perf_event_open" },
#endif
#ifdef __NR_add_key
	{ N(__NR_add_key), "add_key" },
#endif
#ifdef __NR_request_key
	{ N(__NR_request_key), "request_key" },
#endif
#ifdef __NR_keyctl
	{ N(__NR_keyctl), "keyctl" },
#endif
#ifdef __NR_userfaultfd
	{ N(__NR_userfaultfd), "userfaultfd" },
#endif
#ifdef __NR_open_by_handle_at
	{ N(__NR_open_by_handle_at), "open_by_handle_at" },
#endif
#ifdef __NR_swapon
	{ N(__NR_swapon), "swapon" },
#endif
#ifdef __NR_swapoff
	{ N(__NR_swapoff), "swapoff" },
#endif
#ifdef __NR_reboot
	{ N(__NR_reboot), "reboot" },
#endif
#ifdef __NR_settimeofday
	{ N(__NR_settimeofday), "settimeofday" },
#endif
#ifdef __NR_clock_settime
	{ N(__NR_clock_settime), "clock_settime" },
#endif
#ifdef __NR_clock_adjtime
	{ N(__NR_clock_adjtime), "clock_adjtime" },
#endif
#ifdef __NR_adjtimex
	{ N(__NR_adjtimex), "adjtimex" },
#endif
#ifdef __NR_iopl
	{ N(__NR_iopl), "iopl" },
#endif
#ifdef __NR_ioperm
	{ N(__NR_ioperm), "ioperm" },
#endif
#ifdef __NR_acct
	{ N(__NR_acct), "acct" },
#endif
#ifdef __NR_quotactl
	{ N(__NR_quotactl), "quotactl" },
#endif
#ifdef __NR_lookup_dcookie
	{ N(__NR_lookup_dcookie), "lookup_dcookie" },
#endif
#ifdef __NR_unshare
	{ N(__NR_unshare), "unshare" },
#endif
#ifdef __NR_mount
	{ N(__NR_mount), "mount" },
#endif
#ifdef __NR_umount2
	{ N(__NR_umount2), "umount2" },
#endif
#ifdef __NR_pivot_root
	{ N(__NR_pivot_root), "pivot_root" },
#endif
#ifdef __NR_chroot
	{ N(__NR_chroot), "chroot" },
#endif
#ifdef __NR_move_mount
	{ N(__NR_move_mount), "move_mount" },
#endif
#ifdef __NR_open_tree
	{ N(__NR_open_tree), "open_tree" },
#endif
#ifdef __NR_fsopen
	{ N(__NR_fsopen), "fsopen" },
#endif
#ifdef __NR_fsconfig
	{ N(__NR_fsconfig), "fsconfig" },
#endif
#ifdef __NR_fsmount
	{ N(__NR_fsmount), "fsmount" },
#endif
#ifdef __NR_fspick
	{ N(__NR_fspick), "fspick" },
#endif
#ifdef __NR_mount_setattr
	{ N(__NR_mount_setattr), "mount_setattr" },
#endif
#ifdef __NR_ptrace
	{ N(__NR_ptrace), "ptrace" },
#endif
#ifdef __NR_process_vm_readv
	{ N(__NR_process_vm_readv), "process_vm_readv" },
#endif
#ifdef __NR_process_vm_writev
	{ N(__NR_process_vm_writev), "process_vm_writev" },
#endif
#ifdef __NR_setns
	{ N(__NR_setns), "setns" },
#endif
#ifdef __NR_sethostname
	{ N(__NR_sethostname), "sethostname" },
#endif
#ifdef __NR_setdomainname
	{ N(__NR_setdomainname), "setdomainname" },
#endif
#ifdef __NR_read
	{ N(__NR_read), "read" },
#endif
#ifdef __NR_write
	{ N(__NR_write), "write" },
#endif
#ifdef __NR_close
	{ N(__NR_close), "close" },
#endif
#ifdef __NR_fstat
	{ N(__NR_fstat), "fstat" },
#endif
#ifdef __NR_lstat
	{ N(__NR_lstat), "lstat" },
#endif
#ifdef __NR_stat
	{ N(__NR_stat), "stat" },
#endif
#ifdef __NR_newfstatat
	{ N(__NR_newfstatat), "newfstatat" },
#endif
#ifdef __NR_statx
	{ N(__NR_statx), "statx" },
#endif
#ifdef __NR_fstatfs
	{ N(__NR_fstatfs), "fstatfs" },
#endif
#ifdef __NR_statfs
	{ N(__NR_statfs), "statfs" },
#endif
#ifdef __NR_open
	{ N(__NR_open), "open" },
#endif
#ifdef __NR_openat
	{ N(__NR_openat), "openat" },
#endif
#ifdef __NR_lseek
	{ N(__NR_lseek), "lseek" },
#endif
#ifdef __NR_pread64
	{ N(__NR_pread64), "pread64" },
#endif
#ifdef __NR_pwrite64
	{ N(__NR_pwrite64), "pwrite64" },
#endif
#ifdef __NR_readv
	{ N(__NR_readv), "readv" },
#endif
#ifdef __NR_writev
	{ N(__NR_writev), "writev" },
#endif
#ifdef __NR_preadv
	{ N(__NR_preadv), "preadv" },
#endif
#ifdef __NR_pwritev
	{ N(__NR_pwritev), "pwritev" },
#endif
#ifdef __NR_dup
	{ N(__NR_dup), "dup" },
#endif
#ifdef __NR_dup2
	{ N(__NR_dup2), "dup2" },
#endif
#ifdef __NR_dup3
	{ N(__NR_dup3), "dup3" },
#endif
#ifdef __NR_fcntl
	{ N(__NR_fcntl), "fcntl" },
#endif
#ifdef __NR_ioctl
	{ N(__NR_ioctl), "ioctl" },
#endif
#ifdef __NR_fallocate
	{ N(__NR_fallocate), "fallocate" },
#endif
#ifdef __NR_ftruncate
	{ N(__NR_ftruncate), "ftruncate" },
#endif
#ifdef __NR_truncate
	{ N(__NR_truncate), "truncate" },
#endif
#ifdef __NR_fsync
	{ N(__NR_fsync), "fsync" },
#endif
#ifdef __NR_fdatasync
	{ N(__NR_fdatasync), "fdatasync" },
#endif
#ifdef __NR_sync_file_range
	{ N(__NR_sync_file_range), "sync_file_range" },
#endif
#ifdef __NR_sendfile
	{ N(__NR_sendfile), "sendfile" },
#endif
#ifdef __NR_copy_file_range
	{ N(__NR_copy_file_range), "copy_file_range" },
#endif
#ifdef __NR_flock
	{ N(__NR_flock), "flock" },
#endif
#ifdef __NR_fchmod
	{ N(__NR_fchmod), "fchmod" },
#endif
#ifdef __NR_fchmodat
	{ N(__NR_fchmodat), "fchmodat" },
#endif
#ifdef __NR_chown
	{ N(__NR_chown), "chown" },
#endif
#ifdef __NR_fchown
	{ N(__NR_fchown), "fchown" },
#endif
#ifdef __NR_fchownat
	{ N(__NR_fchownat), "fchownat" },
#endif
#ifdef __NR_lchown
	{ N(__NR_lchown), "lchown" },
#endif
#ifdef __NR_umask
	{ N(__NR_umask), "umask" },
#endif
#ifdef __NR_utime
	{ N(__NR_utime), "utime" },
#endif
#ifdef __NR_utimes
	{ N(__NR_utimes), "utimes" },
#endif
#ifdef __NR_utimensat
	{ N(__NR_utimensat), "utimensat" },
#endif
#ifdef __NR_access
	{ N(__NR_access), "access" },
#endif
#ifdef __NR_faccessat
	{ N(__NR_faccessat), "faccessat" },
#endif
#ifdef __NR_readlink
	{ N(__NR_readlink), "readlink" },
#endif
#ifdef __NR_readlinkat
	{ N(__NR_readlinkat), "readlinkat" },
#endif
#ifdef __NR_getcwd
	{ N(__NR_getcwd), "getcwd" },
#endif
#ifdef __NR_chdir
	{ N(__NR_chdir), "chdir" },
#endif
#ifdef __NR_fchdir
	{ N(__NR_fchdir), "fchdir" },
#endif
#ifdef __NR_rename
	{ N(__NR_rename), "rename" },
#endif
#ifdef __NR_renameat
	{ N(__NR_renameat), "renameat" },
#endif
#ifdef __NR_renameat2
	{ N(__NR_renameat2), "renameat2" },
#endif
#ifdef __NR_link
	{ N(__NR_link), "link" },
#endif
#ifdef __NR_linkat
	{ N(__NR_linkat), "linkat" },
#endif
#ifdef __NR_symlink
	{ N(__NR_symlink), "symlink" },
#endif
#ifdef __NR_symlinkat
	{ N(__NR_symlinkat), "symlinkat" },
#endif
#ifdef __NR_unlink
	{ N(__NR_unlink), "unlink" },
#endif
#ifdef __NR_unlinkat
	{ N(__NR_unlinkat), "unlinkat" },
#endif
#ifdef __NR_mknod
	{ N(__NR_mknod), "mknod" },
#endif
#ifdef __NR_mknodat
	{ N(__NR_mknodat), "mknodat" },
#endif
#ifdef __NR_mkdir
	{ N(__NR_mkdir), "mkdir" },
#endif
#ifdef __NR_mkdirat
	{ N(__NR_mkdirat), "mkdirat" },
#endif
#ifdef __NR_rmdir
	{ N(__NR_rmdir), "rmdir" },
#endif
#ifdef __NR_getdents
	{ N(__NR_getdents), "getdents" },
#endif
#ifdef __NR_getdents64
	{ N(__NR_getdents64), "getdents64" },
#endif
#ifdef __NR_fadvise64
	{ N(__NR_fadvise64), "fadvise64" },
#endif
#ifdef __NR_close_range
	{ N(__NR_close_range), "close_range" },
#endif
#ifdef __NR_readahead
	{ N(__NR_readahead), "readahead" },
#endif
#ifdef __NR_pipe
	{ N(__NR_pipe), "pipe" },
#endif
#ifdef __NR_pipe2
	{ N(__NR_pipe2), "pipe2" },
#endif
#ifdef __NR_inotify_init1
	{ N(__NR_inotify_init1), "inotify_init1" },
#endif
#ifdef __NR_inotify_add_watch
	{ N(__NR_inotify_add_watch), "inotify_add_watch" },
#endif
#ifdef __NR_inotify_rm_watch
	{ N(__NR_inotify_rm_watch), "inotify_rm_watch" },
#endif
#ifdef __NR_getxattr
	{ N(__NR_getxattr), "getxattr" },
#endif
#ifdef __NR_lgetxattr
	{ N(__NR_lgetxattr), "lgetxattr" },
#endif
#ifdef __NR_fgetxattr
	{ N(__NR_fgetxattr), "fgetxattr" },
#endif
#ifdef __NR_setxattr
	{ N(__NR_setxattr), "setxattr" },
#endif
#ifdef __NR_lsetxattr
	{ N(__NR_lsetxattr), "lsetxattr" },
#endif
#ifdef __NR_fsetxattr
	{ N(__NR_fsetxattr), "fsetxattr" },
#endif
#ifdef __NR_listxattr
	{ N(__NR_listxattr), "listxattr" },
#endif
#ifdef __NR_llistxattr
	{ N(__NR_llistxattr), "llistxattr" },
#endif
#ifdef __NR_flistxattr
	{ N(__NR_flistxattr), "flistxattr" },
#endif
#ifdef __NR_removexattr
	{ N(__NR_removexattr), "removexattr" },
#endif
#ifdef __NR_sync
	{ N(__NR_sync), "sync" },
#endif
#ifdef __NR_fork
	{ N(__NR_fork), "fork" },
#endif
#ifdef __NR_vfork
	{ N(__NR_vfork), "vfork" },
#endif
#ifdef __NR_clone
	{ N(__NR_clone), "clone" },
#endif
#ifdef __NR_clone3
	{ N(__NR_clone3), "clone3" },
#endif
#ifdef __NR_execve
	{ N(__NR_execve), "execve" },
#endif
#ifdef __NR_execveat
	{ N(__NR_execveat), "execveat" },
#endif
#ifdef __NR_exit
	{ N(__NR_exit), "exit" },
#endif
#ifdef __NR_exit_group
	{ N(__NR_exit_group), "exit_group" },
#endif
#ifdef __NR_wait4
	{ N(__NR_wait4), "wait4" },
#endif
#ifdef __NR_waitid
	{ N(__NR_waitid), "waitid" },
#endif
#ifdef __NR_getpid
	{ N(__NR_getpid), "getpid" },
#endif
#ifdef __NR_getppid
	{ N(__NR_getppid), "getppid" },
#endif
#ifdef __NR_gettid
	{ N(__NR_gettid), "gettid" },
#endif
#ifdef __NR_setsid
	{ N(__NR_setsid), "setsid" },
#endif
#ifdef __NR_getsid
	{ N(__NR_getsid), "getsid" },
#endif
#ifdef __NR_setpgid
	{ N(__NR_setpgid), "setpgid" },
#endif
#ifdef __NR_getpgid
	{ N(__NR_getpgid), "getpgid" },
#endif
#ifdef __NR_getpgrp
	{ N(__NR_getpgrp), "getpgrp" },
#endif
#ifdef __NR_setuid
	{ N(__NR_setuid), "setuid" },
#endif
#ifdef __NR_setgid
	{ N(__NR_setgid), "setgid" },
#endif
#ifdef __NR_setreuid
	{ N(__NR_setreuid), "setreuid" },
#endif
#ifdef __NR_setregid
	{ N(__NR_setregid), "setregid" },
#endif
#ifdef __NR_setresuid
	{ N(__NR_setresuid), "setresuid" },
#endif
#ifdef __NR_setresgid
	{ N(__NR_setresgid), "setresgid" },
#endif
#ifdef __NR_getuid
	{ N(__NR_getuid), "getuid" },
#endif
#ifdef __NR_geteuid
	{ N(__NR_geteuid), "geteuid" },
#endif
#ifdef __NR_getgid
	{ N(__NR_getgid), "getgid" },
#endif
#ifdef __NR_getegid
	{ N(__NR_getegid), "getegid" },
#endif
#ifdef __NR_getgroups
	{ N(__NR_getgroups), "getgroups" },
#endif
#ifdef __NR_setgroups
	{ N(__NR_setgroups), "setgroups" },
#endif
#ifdef __NR_getresuid
	{ N(__NR_getresuid), "getresuid" },
#endif
#ifdef __NR_getresgid
	{ N(__NR_getresgid), "getresgid" },
#endif
#ifdef __NR_capget
	{ N(__NR_capget), "capget" },
#endif
#ifdef __NR_capset
	{ N(__NR_capset), "capset" },
#endif
#ifdef __NR_prctl
	{ N(__NR_prctl), "prctl" },
#endif
#ifdef __NR_arch_prctl
	{ N(__NR_arch_prctl), "arch_prctl" },
#endif
#ifdef __NR_set_tid_address
	{ N(__NR_set_tid_address), "set_tid_address" },
#endif
#ifdef __NR_set_robust_list
	{ N(__NR_set_robust_list), "set_robust_list" },
#endif
#ifdef __NR_get_robust_list
	{ N(__NR_get_robust_list), "get_robust_list" },
#endif
#ifdef __NR_prlimit64
	{ N(__NR_prlimit64), "prlimit64" },
#endif
#ifdef __NR_getrusage
	{ N(__NR_getrusage), "getrusage" },
#endif
#ifdef __NR_getrlimit
	{ N(__NR_getrlimit), "getrlimit" },
#endif
#ifdef __NR_setrlimit
	{ N(__NR_setrlimit), "setrlimit" },
#endif
#ifdef __NR_sched_yield
	{ N(__NR_sched_yield), "sched_yield" },
#endif
#ifdef __NR_sched_getaffinity
	{ N(__NR_sched_getaffinity), "sched_getaffinity" },
#endif
#ifdef __NR_sched_setaffinity
	{ N(__NR_sched_setaffinity), "sched_setaffinity" },
#endif
#ifdef __NR_sched_getparam
	{ N(__NR_sched_getparam), "sched_getparam" },
#endif
#ifdef __NR_sched_setparam
	{ N(__NR_sched_setparam), "sched_setparam" },
#endif
#ifdef __NR_sched_setscheduler
	{ N(__NR_sched_setscheduler), "sched_setscheduler" },
#endif
#ifdef __NR_sched_getscheduler
	{ N(__NR_sched_getscheduler), "sched_getscheduler" },
#endif
#ifdef __NR_sched_get_priority_max
	{ N(__NR_sched_get_priority_max), "sched_get_priority_max" },
#endif
#ifdef __NR_sched_get_priority_min
	{ N(__NR_sched_get_priority_min), "sched_get_priority_min" },
#endif
#ifdef __NR_sched_rr_get_interval
	{ N(__NR_sched_rr_get_interval), "sched_rr_get_interval" },
#endif
#ifdef __NR_personality
	{ N(__NR_personality), "personality" },
#endif
#ifdef __NR_setpriority
	{ N(__NR_setpriority), "setpriority" },
#endif
#ifdef __NR_getpriority
	{ N(__NR_getpriority), "getpriority" },
#endif
#ifdef __NR_kill
	{ N(__NR_kill), "kill" },
#endif
#ifdef __NR_tkill
	{ N(__NR_tkill), "tkill" },
#endif
#ifdef __NR_tgkill
	{ N(__NR_tgkill), "tgkill" },
#endif
#ifdef __NR_pause
	{ N(__NR_pause), "pause" },
#endif
#ifdef __NR_ioprio_get
	{ N(__NR_ioprio_get), "ioprio_get" },
#endif
#ifdef __NR_ioprio_set
	{ N(__NR_ioprio_set), "ioprio_set" },
#endif
#ifdef __NR_getcpu
	{ N(__NR_getcpu), "getcpu" },
#endif
#ifdef __NR_rseq
	{ N(__NR_rseq), "rseq" },
#endif
#ifdef __NR_mmap
	{ N(__NR_mmap), "mmap" },
#endif
#ifdef __NR_mprotect
	{ N(__NR_mprotect), "mprotect" },
#endif
#ifdef __NR_munmap
	{ N(__NR_munmap), "munmap" },
#endif
#ifdef __NR_mremap
	{ N(__NR_mremap), "mremap" },
#endif
#ifdef __NR_madvise
	{ N(__NR_madvise), "madvise" },
#endif
#ifdef __NR_msync
	{ N(__NR_msync), "msync" },
#endif
#ifdef __NR_mincore
	{ N(__NR_mincore), "mincore" },
#endif
#ifdef __NR_brk
	{ N(__NR_brk), "brk" },
#endif
#ifdef __NR_mlock
	{ N(__NR_mlock), "mlock" },
#endif
#ifdef __NR_munlock
	{ N(__NR_munlock), "munlock" },
#endif
#ifdef __NR_mlockall
	{ N(__NR_mlockall), "mlockall" },
#endif
#ifdef __NR_munlockall
	{ N(__NR_munlockall), "munlockall" },
#endif
#ifdef __NR_membarrier
	{ N(__NR_membarrier), "membarrier" },
#endif
#ifdef __NR_rt_sigaction
	{ N(__NR_rt_sigaction), "rt_sigaction" },
#endif
#ifdef __NR_rt_sigprocmask
	{ N(__NR_rt_sigprocmask), "rt_sigprocmask" },
#endif
#ifdef __NR_rt_sigreturn
	{ N(__NR_rt_sigreturn), "rt_sigreturn" },
#endif
#ifdef __NR_rt_sigpending
	{ N(__NR_rt_sigpending), "rt_sigpending" },
#endif
#ifdef __NR_rt_sigtimedwait
	{ N(__NR_rt_sigtimedwait), "rt_sigtimedwait" },
#endif
#ifdef __NR_rt_sigqueueinfo
	{ N(__NR_rt_sigqueueinfo), "rt_sigqueueinfo" },
#endif
#ifdef __NR_rt_tgsigqueueinfo
	{ N(__NR_rt_tgsigqueueinfo), "rt_tgsigqueueinfo" },
#endif
#ifdef __NR_sigaltstack
	{ N(__NR_sigaltstack), "sigaltstack" },
#endif
#ifdef __NR_signalfd
	{ N(__NR_signalfd), "signalfd" },
#endif
#ifdef __NR_signalfd4
	{ N(__NR_signalfd4), "signalfd4" },
#endif
#ifdef __NR_clock_gettime
	{ N(__NR_clock_gettime), "clock_gettime" },
#endif
#ifdef __NR_clock_getres
	{ N(__NR_clock_getres), "clock_getres" },
#endif
#ifdef __NR_clock_nanosleep
	{ N(__NR_clock_nanosleep), "clock_nanosleep" },
#endif
#ifdef __NR_nanosleep
	{ N(__NR_nanosleep), "nanosleep" },
#endif
#ifdef __NR_gettimeofday
	{ N(__NR_gettimeofday), "gettimeofday" },
#endif
#ifdef __NR_time
	{ N(__NR_time), "time" },
#endif
#ifdef __NR_times
	{ N(__NR_times), "times" },
#endif
#ifdef __NR_getitimer
	{ N(__NR_getitimer), "getitimer" },
#endif
#ifdef __NR_setitimer
	{ N(__NR_setitimer), "setitimer" },
#endif
#ifdef __NR_timer_create
	{ N(__NR_timer_create), "timer_create" },
#endif
#ifdef __NR_timer_delete
	{ N(__NR_timer_delete), "timer_delete" },
#endif
#ifdef __NR_timer_gettime
	{ N(__NR_timer_gettime), "timer_gettime" },
#endif
#ifdef __NR_timer_settime
	{ N(__NR_timer_settime), "timer_settime" },
#endif
#ifdef __NR_timer_getoverrun
	{ N(__NR_timer_getoverrun), "timer_getoverrun" },
#endif
#ifdef __NR_timerfd_create
	{ N(__NR_timerfd_create), "timerfd_create" },
#endif
#ifdef __NR_timerfd_gettime
	{ N(__NR_timerfd_gettime), "timerfd_gettime" },
#endif
#ifdef __NR_timerfd_settime
	{ N(__NR_timerfd_settime), "timerfd_settime" },
#endif
#ifdef __NR_alarm
	{ N(__NR_alarm), "alarm" },
#endif
#ifdef __NR_socket
	{ N(__NR_socket), "socket" },
#endif
#ifdef __NR_socketpair
	{ N(__NR_socketpair), "socketpair" },
#endif
#ifdef __NR_connect
	{ N(__NR_connect), "connect" },
#endif
#ifdef __NR_bind
	{ N(__NR_bind), "bind" },
#endif
#ifdef __NR_listen
	{ N(__NR_listen), "listen" },
#endif
#ifdef __NR_accept
	{ N(__NR_accept), "accept" },
#endif
#ifdef __NR_accept4
	{ N(__NR_accept4), "accept4" },
#endif
#ifdef __NR_sendto
	{ N(__NR_sendto), "sendto" },
#endif
#ifdef __NR_sendmsg
	{ N(__NR_sendmsg), "sendmsg" },
#endif
#ifdef __NR_sendmmsg
	{ N(__NR_sendmmsg), "sendmmsg" },
#endif
#ifdef __NR_recvfrom
	{ N(__NR_recvfrom), "recvfrom" },
#endif
#ifdef __NR_recvmsg
	{ N(__NR_recvmsg), "recvmsg" },
#endif
#ifdef __NR_recvmmsg
	{ N(__NR_recvmmsg), "recvmmsg" },
#endif
#ifdef __NR_getsockname
	{ N(__NR_getsockname), "getsockname" },
#endif
#ifdef __NR_getpeername
	{ N(__NR_getpeername), "getpeername" },
#endif
#ifdef __NR_getsockopt
	{ N(__NR_getsockopt), "getsockopt" },
#endif
#ifdef __NR_setsockopt
	{ N(__NR_setsockopt), "setsockopt" },
#endif
#ifdef __NR_shutdown
	{ N(__NR_shutdown), "shutdown" },
#endif
#ifdef __NR_poll
	{ N(__NR_poll), "poll" },
#endif
#ifdef __NR_ppoll
	{ N(__NR_ppoll), "ppoll" },
#endif
#ifdef __NR_select
	{ N(__NR_select), "select" },
#endif
#ifdef __NR_pselect6
	{ N(__NR_pselect6), "pselect6" },
#endif
#ifdef __NR_epoll_create
	{ N(__NR_epoll_create), "epoll_create" },
#endif
#ifdef __NR_epoll_create1
	{ N(__NR_epoll_create1), "epoll_create1" },
#endif
#ifdef __NR_epoll_ctl
	{ N(__NR_epoll_ctl), "epoll_ctl" },
#endif
#ifdef __NR_epoll_wait
	{ N(__NR_epoll_wait), "epoll_wait" },
#endif
#ifdef __NR_epoll_pwait
	{ N(__NR_epoll_pwait), "epoll_pwait" },
#endif
#ifdef __NR_eventfd
	{ N(__NR_eventfd), "eventfd" },
#endif
#ifdef __NR_eventfd2
	{ N(__NR_eventfd2), "eventfd2" },
#endif
#ifdef __NR_futex
	{ N(__NR_futex), "futex" },
#endif
#ifdef __NR_futex_waitv
	{ N(__NR_futex_waitv), "futex_waitv" },
#endif
#ifdef __NR_uname
	{ N(__NR_uname), "uname" },
#endif
#ifdef __NR_sysinfo
	{ N(__NR_sysinfo), "sysinfo" },
#endif
#ifdef __NR_getrandom
	{ N(__NR_getrandom), "getrandom" },
#endif
#ifdef __NR_memfd_create
	{ N(__NR_memfd_create), "memfd_create" },
#endif
};
