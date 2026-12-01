/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Windows implementation of the control transport of the platform seam
 * (src/platform.h): named pipes in place of AF_UNIX sockets, and duplicated
 * handles in place of SCM_RIGHTS.  Stub: every entry returns -ENOTSUP and
 * names the API it will use; the frame format itself (u32 length + JSON,
 * src/ctl.c:299) is portable and needs no port. */

#include "../platform.h"
#include "win.h"
#include "win_shim.h"
#include <errno.h>

int juno_plat_ctl_listen(const char *endpoint, juno_plat_fd *out)
{
	/* TODO Windows: CreateNamedPipeW (kernel32) on \\.\pipe\juno-<user>-<cell>,
	 * as many instances as supervisor slots (src/supervisor.c:23).  AF_UNIX
	 * exists on Windows but has no SCM_RIGHTS, so it buys nothing here. */
	HANDLE pipe = INVALID_HANDLE_VALUE;

	(void)pipe;
	(void)endpoint;
	(void)out;
	return -ENOTSUP;
}

int juno_plat_ctl_accept(juno_plat_fd listener, juno_plat_fd *out)
{
	/* TODO Windows: ConnectNamedPipe (kernel32) with an OVERLAPPED wait, or
	 * one thread per instance; replaces accept (src/supervisor.c:1538). */
	(void)listener;
	(void)out;
	return -ENOTSUP;
}

int juno_plat_ctl_connect(const char *endpoint, juno_plat_fd *out)
{
	/* TODO Windows: CreateFileW on the pipe name (kernel32), retrying while
	 * WaitNamedPipeW says the instances are busy; replaces the AF_UNIX
	 * connect of juno_ctl_connect (src/ctl.c:219). */
	(void)endpoint;
	(void)out;
	return -ENOTSUP;
}

int juno_plat_peer_uid(juno_plat_fd conn, unsigned *uid)
{
	/* TODO Windows: GetNamedPipeClientProcessId (kernel32), then
	 * OpenProcessToken + GetTokenInformation(TokenUser) (advapi32); this is
	 * the SO_PEERCRED check of peer_is_us (src/supervisor.c:1341). */
	(void)conn;
	(void)uid;
	return -ENOTSUP;
}

int juno_plat_send_fd(juno_plat_fd conn, int fd)
{
	/* TODO Windows: WSADuplicateHandle (ws2_32) against the peer pid from
	 * GetNamedPipeClientProcessId, then the returned blob over the pipe; the
	 * frames keep naming slots by index (docs/protocol.md), so the protocol
	 * is unchanged.  Sockets need this; plain kernel objects use
	 * DuplicateHandle (kernel32). */
	SOCKET s = INVALID_SOCKET;

	(void)s;
	(void)conn;
	(void)fd;
	return -ENOTSUP;
}

int juno_plat_recv_fd(juno_plat_fd conn, int *fd)
{
	/* TODO Windows: read the WSADuplicateHandle blob from the pipe and
	 * rebuild the descriptor with WSASocket (ws2_32); the Linux side is
	 * ns_recv_fd (src/ns/safe.c:113). */
	(void)conn;
	(void)fd;
	return -ENOTSUP;
}
