/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Windows egress proxy and host-side egress rules stub: the listener runs in a
 * host helper process, as there is no netns. Every entry returns -ENOTSUP. */

#include "../platform.h"
#include "win.h"
#include "win_shim.h"
#include <errno.h>

int juno_plat_proxy_spawn(const juno_spec *spec, juno_plat_fd cell)
{
	/* TODO Windows: a WinSock2 CONNECT proxy in a helper process (WSASocketW,
	 * select, WSAConnect), exact host:port allowlist kept from
	 * host_allowed (src/ns/proxy.c:49); DNS resolves on the host side, like
	 * today.  juno_plat_spawn starts it, the control pipe is its life line. */
	SOCKET listen_sock = INVALID_SOCKET;

	(void)listen_sock;
	(void)spec;
	(void)cell;
	return -ENOTSUP;
}

int juno_plat_egress_apply(const juno_spec *spec)
{
	/* TODO Windows: only the HCS backend needs host-side rules: Windows
	 * Filtering Platform filters (FwpmEngineOpen/FwpmFilterAdd), which need
	 * an elevated process.  The qemu backend keeps the rules in the Linux
	 * guest (rtnetlink, unchanged, src/ns/egress.c:186). */
	(void)spec;
	return -ENOTSUP;
}
