/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* The qemu backend on a Windows host.  The command lines come from the shared
 * generator of src/qemu.c (juno_qemu_dry_run) with WHPX as the first
 * accelerator; the launcher and the guest channel are the Windows parts.
 * Stub: everything that touches the host returns -ENOTSUP and names the API it
 * will use.  Registered under the same backend name "qemu" (src/win/win.h) so
 * spec files do not change between hosts. */

#include "../internal.h"
#include "../platform.h"
#include "win.h"
#include "win_shim.h"
#include <errno.h>
#include <stdio.h>

int win_whpx_available(void)
{
	/* TODO Windows: WHvGetCapability (Windows Hypervisor Platform, the API
	 * qemu's whpx backend is built on) to report the accelerator like
	 * juno_apparmor_report does for AppArmor (src/probe.c:10). */
	return -ENOTSUP;
}

/* WHPX first, TCG as the fallback, in the order of juno_qemu_dry_run. */
static const char *const accels_win[] = { "whpx", "tcg", NULL };

static int qemu_win_probe(char *report, size_t len)
{
	snprintf(report, len,
		"backend: qemu (windows host; stub: command lines are generated, nothing boots)\n"
		"caveat: accel whpx (Windows Hypervisor Platform), tcg fallback; availability not probed yet\n"
		"caveat: host shares: virtiofs needs a host daemon no Windows port of virtiofsd is known for (unverified); 9p local needs a qemu build with virtfs (unverified); SMB via a Windows share mounted by the guest is the fallback\n"
		"caveat: the # share lines of the dry run are the Linux virtiofsd commands, placeholders until the share helper is parameterized\n"
		"caveat: vhost-vsock needs host AF_VSOCK (Linux only, unverified for qemu Windows builds): the guest channel is virtio-serial over a host socket instead\n"
		"caveat: net = nat only (slirp); publish stays hostfwd, egress rules move into the guest\n");
	return 0;
}

/* The ns-only refusals are the host's, not the guest's: the shared validator of
 * src/qemu.c applies unchanged on a Windows host. */
static int qemu_win_validate(const juno_spec *s)
{
	return juno_qemu_backend.validate(s);
}

static int qemu_win_dry_run(const juno_spec *s, FILE *out)
{
	return juno_qemu_dry_run(s, out, accels_win);
}

static int qemu_win_start(const juno_spec *s, juno_cell *c)
{
	/* TODO Windows: CreateProcessW (kernel32) of the qemu build with the argv
	 * of juno_qemu_dry_run, -accel whpx; the control channel is a QMP
	 * chardev socket (WinSock2) in the runtime dir; @RUN@ becomes
	 * %LOCALAPPDATA%\\juno\\<name> (juno_dirs, src/ctl.c:28). */
	(void)s;
	(void)c;
	juno_seterr("qemu backend (windows): booting is not implemented yet; use --dry-run");
	return -ENOTSUP;
}

static int qemu_win_kill(juno_cell *c, int sig)
{
	/* TODO Windows: QMP quit first (the graceful stop), then
	 * OpenProcess + TerminateProcess (kernel32) on the qemu process, which
	 * is what juno_cell_pid reports (the VM, not the payload). */
	(void)c;
	(void)sig;
	juno_seterr("qemu backend (windows): kill is not implemented yet");
	return -ENOTSUP;
}

static int qemu_win_wait(juno_cell *c, int *status, int timeout_ms)
{
	/* TODO Windows: WaitForSingleObject + GetExitCodeProcess (kernel32) on
	 * the qemu process; the payload's exit code arrives over the guest
	 * channel, so *status needs the mapping note of juno_plat_wait. */
	(void)c;
	(void)status;
	(void)timeout_ms;
	juno_seterr("qemu backend (windows): wait is not implemented yet");
	return -ENOTSUP;
}

static int qemu_win_exec(juno_cell *c, char *const argv[], int *status)
{
	/* TODO Windows: the guest channel (virtio-serial over a WinSock2 socket)
	 * carries the exec frames of docs/protocol.md; descriptors are streams,
	 * as on the Linux qemu plan (docs/backends.md "Caveats"). */
	(void)c;
	(void)argv;
	(void)status;
	juno_seterr("qemu backend (windows): exec is not implemented yet");
	return -ENOTSUP;
}

static int qemu_win_exec_tty(juno_cell *c, char *const argv[], int *master, int *donefd)
{
	/* TODO Windows: the same exec channel plus CreatePseudoConsole (ConPTY)
	 * for the tty; the master handed out is a ConPTY handle. */
	(void)c;
	(void)argv;
	(void)master;
	(void)donefd;
	juno_seterr("qemu backend (windows): exec_tty is not implemented yet");
	return -ENOTSUP;
}

static int qemu_win_exec_done(juno_cell *c, int donefd, int *status)
{
	/* TODO Windows: poll the ConPTY side of juno_plat_open_pty until the
	 * exec ends, then the channel's exit frame. */
	(void)c;
	(void)donefd;
	(void)status;
	juno_seterr("qemu backend (windows): exec_done is not implemented yet");
	return -ENOTSUP;
}

static void qemu_win_release(juno_cell *c)
{
	/* the workdir and sockets of the cell go through juno_plat_rm_tree
	 * (src/win/platform.c) once the launcher exists */
	(void)c;
}

const struct juno_backend juno_qemu_win_backend = {
	.name = "qemu",
	.probe = qemu_win_probe,
	.start = qemu_win_start,
	.kill = qemu_win_kill,
	.wait = qemu_win_wait,
	.exec = qemu_win_exec,
	.exec_tty = qemu_win_exec_tty,
	.exec_done = qemu_win_exec_done,
	.release = qemu_win_release,
	.validate = qemu_win_validate,
	.dry_run = qemu_win_dry_run,
};
