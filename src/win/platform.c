/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Windows implementation of the process, terminal and filesystem operations of
 * the platform seam (src/platform.h).  Stub: every entry returns -ENOTSUP and
 * names the API it will use. */

#include "../platform.h"
#include "win.h"
#include "win_shim.h"
#include <errno.h>

int juno_plat_spawn(const char *const argv[], juno_plat_fd *out)
{
	/* TODO Windows: CreateProcessW (kernel32) with the argv the caller built;
	 * replaces fork + execvp, which the supervisor uses for helpers
	 * (src/supervisor.c:854) and the qemu launcher will use. */
	(void)argv;
	(void)out;
	return -ENOTSUP;
}

int juno_plat_wait(juno_plat_fd proc, int *exit_code, int timeout_ms)
{
	/* TODO Windows: WaitForSingleObject + GetExitCodeProcess (kernel32) on the
	 * process handle; POSIX wait statuses do not exist, so *exit_code is the
	 * raw process exit code (tools/juno.c:185 maps them differently). */
	HANDLE h = (HANDLE)proc;

	(void)h;		/* a stub, but the handle round trip is the interface */
	(void)exit_code;
	(void)timeout_ms;
	return -ENOTSUP;
}

int juno_plat_kill(juno_plat_fd proc, int sig)
{
	/* TODO Windows: OpenProcess + TerminateProcess (kernel32); every signal
	 * becomes a graceful stop and SIGKILL a TerminateProcess. */
	(void)proc;
	(void)sig;
	return -ENOTSUP;
}

int juno_plat_open_pty(juno_plat_fd *master, juno_plat_fd *slave)
{
	/* TODO Windows: CreatePseudoConsole (ConPTY); there is no posix_openpt,
	 * and the two-descriptor interface becomes one console handle. */
	(void)master;
	(void)slave;
	return -ENOTSUP;
}

int juno_plat_mkdir_secure(const char *path, int nverify)
{
	/* TODO Windows: CreateDirectoryW plus an owner-only ACL through
	 * SetNamedSecurityInfo (advapi32); O_NOFOLLOW has no equivalent, the ACL
	 * is the boundary. */
	(void)path;
	(void)nverify;
	return -ENOTSUP;
}

int juno_plat_rm_tree(const char *path)
{
	/* TODO Windows: recursive DeleteFileW / RemoveDirectoryW (kernel32); the
	 * fd-relative walk of juno_rm_tree (src/ctl.c:86) becomes
	 * NtQueryDirectoryFile-style handle-relative listing (unverified). */
	(void)path;
	return -ENOTSUP;
}

int juno_plat_reflink(int src_fd, int dst_fd)
{
	/* TODO Windows: FSCTL_DUPLICATE_EXTENTS_TO_FILE (ReFS block cloning);
	 * NTFS takes the plain-copy path of cp_data (src/snapshot.c:202). */
	(void)src_fd;
	(void)dst_fd;
	return -ENOTSUP;
}
