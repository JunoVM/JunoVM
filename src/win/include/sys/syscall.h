/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Shim: sys/syscall.h for the MinGW cross syntax check (make win-core).
 * Only what src/ns/ns.h:47 names: SYS_clone and the libc syscall() trampoline. */
#ifndef JUNO_WIN_SYS_SYSCALL_H
#define JUNO_WIN_SYS_SYSCALL_H

#ifndef SYS_clone
#define SYS_clone 56		/* x86_64 syscall number; syntax check only */
#endif

long syscall(long number, ...);

#endif
