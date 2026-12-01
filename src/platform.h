/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef JUNO_PLATFORM_H
#define JUNO_PLATFORM_H

/* The platform seam of juno: the host operations the portable core (spec,
 * specfile, policy, secret, preset, ctl client, supervisor, qemu backend) needs.
 * The Linux-only backend under src/ns/ does not go through this seam; it stays
 * where it is.
 *
 * Linux: nothing includes this header yet, so defining it changes no symbol
 * and no behaviour.  The "Linux today" lines below name the code that already
 * implements each operation; migrating those call sites to juno_plat_* and
 * moving the bodies into a src/platform_linux.c is the next step.
 *
 * Windows: every operation is implemented under src/win/ as a stub that
 * returns -ENOTSUP and names the API it will use.  The prototypes below are
 * shared by both platforms; only juno_plat_fd differs.
 */

#include "internal.h"

/* A descriptor-ish handle of the seam.
 * Linux: an int fd (or pid for the process ops, as today).
 * Windows: a HANDLE or SOCKET carried as an integer, the way the CRT does with
 * _open_osfhandle; the int fd fields of juno_cell (internal.h) must widen to
 * this type on a Windows build. */
#ifdef _WIN32
typedef intptr_t juno_plat_fd;
#else
typedef int juno_plat_fd;
#endif

/* --- control transport (src/win/ctl_win.c) ---
 * The protocol frames of docs/protocol.md are portable byte shuffling
 * (ctl_parse_frame src/ctl.c:316); only the endpoint and the descriptor
 * passing differ per platform.  ENDPOINT is a filesystem path on Linux and a
 * pipe name (\\.\pipe\juno-<user>-<name>) on Windows. */

/* Linux today: bind_socket src/supervisor.c:1349 (AF_UNIX, SOCK_STREAM).
 * Windows: CreateNamedPipeW (kernel32), one instance per client slot. */
int juno_plat_ctl_listen(const char *endpoint, juno_plat_fd *out);

/* Linux today: accept_clients src/supervisor.c:1538 (accept, SOCK_CLOEXEC).
 * Windows: ConnectNamedPipe (kernel32). */
int juno_plat_ctl_accept(juno_plat_fd listener, juno_plat_fd *out);

/* Linux today: juno_ctl_connect src/ctl.c:219 (AF_UNIX connect, by cell name).
 * Windows: CreateFileW on the pipe name (kernel32). */
int juno_plat_ctl_connect(const char *endpoint, juno_plat_fd *out);

/* Linux today: peer_is_us src/supervisor.c:1341 (SO_PEERCRED vs geteuid).
 * Windows: GetNamedPipeClientProcessId + OpenProcessToken/GetTokenInformation. */
int juno_plat_peer_uid(juno_plat_fd conn, unsigned *uid);

/* --- descriptor passing (src/win/ctl_win.c) ---
 * The frames name each descriptor by slot ("fds":{...}, docs/protocol.md), so
 * the protocol itself never assumes SCM_RIGHTS. */

/* Linux today: ns_send_fd src/ns/safe.c:95 and ctl_send_frame src/ctl.c:387
 * (SCM_RIGHTS control message).
 * Windows: WSADuplicateHandle into the peer, announced over the pipe. */
int juno_plat_send_fd(juno_plat_fd conn, int fd);

/* Linux today: ns_recv_fd src/ns/safe.c:113 and ctl_read_frame src/ctl.c:347
 * (SCM_RIGHTS, MSG_CMSG_CLOEXEC).
 * Windows: WSADuplicateHandle in the peer role, then WSASocket. */
int juno_plat_recv_fd(juno_plat_fd conn, int *fd);

/* --- process control (src/win/platform.c) ---
 * Linux forks a supervisor helper per request (src/supervisor.c:854, 1053) and
 * forks the detached supervisor itself (src/supervisor.c:2009).  Windows has no
 * fork: the plan is a re-exec'd juno.exe child per request, which is why the
 * seam takes an argv here and not a function pointer. */

/* Linux today: fork + execvp (qemu launcher, to be written); src/supervisor.c:854.
 * Windows: CreateProcessW (kernel32). */
int juno_plat_spawn(const char *const argv[], juno_plat_fd *out);

/* Linux today: waitpid / pidfd poll (handle_cell_exit src/supervisor.c:1641).
 * Windows: WaitForSingleObject + GetExitCodeProcess (kernel32). */
int juno_plat_wait(juno_plat_fd proc, int *exit_code, int timeout_ms);

/* Linux today: kill(2) through the backend (remote_kill src/ctl.c:601; the
 * supervisor's SIGTERM/SIGKILL at src/supervisor.c:1757).  SIG is a POSIX
 * signal number on Linux; Windows maps SIGKILL to TerminateProcess and
 * everything else to a graceful stop.
 * Windows: OpenProcess + TerminateProcess (kernel32). */
int juno_plat_kill(juno_plat_fd proc, int sig);

/* --- terminal (src/win/platform.c) --- */

/* Linux today: ns_open_pty src/ns/exec.c:26 (openpty, used by run -t and exec).
 * Windows: CreatePseudoConsole (ConPTY). */
int juno_plat_open_pty(juno_plat_fd *master, juno_plat_fd *slave);

/* --- host filesystem (src/win/platform.c) --- */

/* Linux today: juno_mkdir_secure src/ctl.c:1181 (openat walk, O_NOFOLLOW).
 * Windows: CreateDirectoryW with an explicit owner-only ACL
 * (SetNamedSecurityInfo, advapi32). */
int juno_plat_mkdir_secure(const char *path, int nverify);

/* Linux today: juno_rm_tree src/ctl.c:162 (iterative, fd-relative removal).
 * Windows: recursive DeleteFileW / RemoveDirectoryW (kernel32). */
int juno_plat_rm_tree(const char *path);

/* Linux today: FICLONE ioctl src/snapshot.c:207 (macro src/snapshot.c:31).
 * Windows: FSCTL_DUPLICATE_EXTENTS_TO_FILE (ReFS block cloning; NTFS needs the
 * plain-copy fallback of cp_data src/snapshot.c:202). */
int juno_plat_reflink(int src_fd, int dst_fd);

/* --- egress proxy and secrets (src/win/proxy_win.c) ---
 * The CONNECT proxy itself is plain sockets (src/ns/proxy.c:26-33) and the
 * secret sources are portable file/env reads (src/secret.c:22-107); only the
 * topology differs: the listener sits in the cell netns on Linux and on the
 * host (guest routes through it) on Windows. */

/* Linux today: ns_proxy_spawn src/ns/proxy.c:413 (helper in the cell netns,
 * resolver outside).
 * Windows: WinSock2 listener in a helper process (WSASocketW, select). */
int juno_plat_proxy_spawn(const juno_spec *spec, juno_plat_fd cell);

/* Linux today: ns_egress_apply src/ns/egress.c:186 (rtnetlink routes in the
 * cell netns, before capabilities are dropped).  On the qemu backend these
 * rules live in the Linux guest, not on the host; only the HCS backend needs
 * them host-side.
 * Windows: Windows Filtering Platform filters (FwpmFilterAdd, needs admin). */
int juno_plat_egress_apply(const juno_spec *spec);

#endif
