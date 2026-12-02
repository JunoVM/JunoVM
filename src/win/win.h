/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef JUNO_WIN_H
#define JUNO_WIN_H

/* Declarations of the Windows stubs, registered in src/backend.c in place of
 * the Linux backends. */

#include "../internal.h"
#include "../platform.h"

/* src/win/qemu_win.c: qemu on a Windows host (WHPX). */
extern const struct juno_backend juno_qemu_win_backend;
/* src/win/hcs.c: Windows containers through the Host Compute Service. */
extern const struct juno_backend juno_winc_backend;

/* 0 when the accelerator is available, -ENOTSUP while stubbed.
 * qemu_win.c: WHvGetCapability (Windows Hypervisor Platform). */
int win_whpx_available(void);
/* hcs.c: the vmcompute service (OpenServiceW). */
int win_hcs_available(void);

#endif
