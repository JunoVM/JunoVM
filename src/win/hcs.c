/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* The Windows containers backend: cells through the Host Compute Service (HCS),
 * the vmcompute service that Docker's hcsshim also drives.  Process isolation
 * puts the payload in a server silo on the host kernel; Hyper-V isolation puts
 * it in a utility VM.  Stub: every entry returns -ENOTSUP and names the API it
 * will use.  The HCS create document (its JSON schema) is the surface where the
 * spec keys map; its field names are not invented here and must be taken from
 * the SDK before anything is written. */

#include "../internal.h"
#include "../platform.h"
#include "win.h"
#include "win_shim.h"
#include <errno.h>
#include <stdio.h>

int win_hcs_available(void)
{
	/* TODO Windows: the vmcompute service (OpenServiceW, advapi32), the DLL
	 * the Hcs* functions live in; report it the way juno_probe reports
	 * cgroups (src/probe.c:39). */
	return -ENOTSUP;
}

static int winc_probe(char *report, size_t len)
{
	snprintf(report, len,
		"backend: winc (windows containers through the Host Compute Service; stub, nothing starts)\n"
		"caveat: process isolation runs the payload on the host kernel in a silo; Hyper-V isolation in a utility VM\n"
		"caveat: the image is a Windows layer stack; there is no host-ro / dir:PATH root, no Linux bind semantics\n"
		"caveat: limits are job objects (mem, pids), not cgroups; seccomp and landlock have no counterpart\n"
		"caveat: availability of the vmcompute service is not probed yet\n");
	return 0;
}

static int winc_validate(const juno_spec *s)
{
	/* TODO Windows: the HCS create document decides what maps: argv/env/cwd
	 * map directly; mem/pids map to job object limits; everything the ns
	 * backend enforces with namespaces (root kinds, binds, masks, idmap,
	 * seccomp profiles, landlock) is refused or ignored here, like the
	 * shared qemu validator does (src/qemu.c:70). */
	(void)s;
	juno_seterr("winc backend: not implemented yet");
	return -ENOTSUP;
}

static int winc_dry_run(const juno_spec *s, FILE *out)
{
	/* TODO Windows: print the HCS create document the start would send, the
	 * way the qemu backend prints command lines (src/qemu.c:179); the
	 * document's field names need the SDK, they are not guessed here. */
	(void)s;
	(void)out;
	juno_seterr("winc backend: dry run is not implemented yet");
	return -ENOTSUP;
}

static int winc_start(const juno_spec *s, juno_cell *c)
{
	/* TODO Windows: HcsCreateComputeSystem + HcsStartComputeSystem
	 * (vmcompute.dll) with the layered root and a job object
	 * (CreateJobObjectW + AssignProcessToJobObject) for the limits. */
	(void)s;
	(void)c;
	juno_seterr("winc backend: starting is not implemented yet");
	return -ENOTSUP;
}

static int winc_kill(juno_cell *c, int sig)
{
	/* TODO Windows: HcsShutdownComputeSystem, then HcsTerminateComputeSystem
	 * (vmcompute.dll) for SIGKILL, as the graceful-then-hard order of
	 * begin_stop (src/supervisor.c:375). */
	(void)c;
	(void)sig;
	juno_seterr("winc backend: kill is not implemented yet");
	return -ENOTSUP;
}

static int winc_wait(juno_cell *c, int *status, int timeout_ms)
{
	/* TODO Windows: the utility VM handle for Hyper-V isolation
	 * (WaitForSingleObject, kernel32); process isolation waits on the
	 * payload's process handle in the job object. */
	(void)c;
	(void)status;
	(void)timeout_ms;
	juno_seterr("winc backend: wait is not implemented yet");
	return -ENOTSUP;
}

static int winc_exec(juno_cell *c, char *const argv[], int *status)
{
	/* TODO Windows: HcsCreateProcess (vmcompute.dll) inside the compute
	 * system, descriptors over the exec pipe pair (DuplicateHandle). */
	(void)c;
	(void)argv;
	(void)status;
	juno_seterr("winc backend: exec is not implemented yet");
	return -ENOTSUP;
}

static int winc_exec_tty(juno_cell *c, char *const argv[], int *master, int *donefd)
{
	/* TODO Windows: the same HcsCreateProcess with a ConPTY
	 * (CreatePseudoConsole) attached to its stdio pipes. */
	(void)c;
	(void)argv;
	(void)master;
	(void)donefd;
	juno_seterr("winc backend: exec_tty is not implemented yet");
	return -ENOTSUP;
}

static int winc_exec_done(juno_cell *c, int donefd, int *status)
{
	/* TODO Windows: poll the ConPTY handle until the HcsCreateProcess
	 * payload ends and read its exit code. */
	(void)c;
	(void)donefd;
	(void)status;
	juno_seterr("winc backend: exec_done is not implemented yet");
	return -ENOTSUP;
}

static void winc_release(juno_cell *c)
{
	/* the layer scratch and job objects of the cell are released through
	 * HcsCloseComputeSystem (vmcompute.dll) once the start exists */
	(void)c;
}

const struct juno_backend juno_winc_backend = {
	.name = "winc",
	.probe = winc_probe,
	.start = winc_start,
	.kill = winc_kill,
	.wait = winc_wait,
	.exec = winc_exec,
	.exec_tty = winc_exec_tty,
	.exec_done = winc_exec_done,
	.release = winc_release,
	.validate = winc_validate,
	.dry_run = winc_dry_run,
};
