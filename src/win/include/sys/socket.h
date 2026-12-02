/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Shim: POSIX sys/socket.h for the MinGW cross syntax check (make win-core).
 * Everything lives in the WinSock headers. */
#ifndef JUNO_WIN_SYS_SOCKET_H
#define JUNO_WIN_SYS_SOCKET_H

#include <winsock2.h>
#include <ws2tcpip.h>

#endif
