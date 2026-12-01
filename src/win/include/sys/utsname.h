/* Copyright 2026, Dario Casalinuovo. All rights reserved. */
/* Shim: POSIX sys/utsname.h for the MinGW cross syntax check (make win-core).
 * struct utsname and uname() do not exist on Windows; the layout matches POSIX
 * so the portable core can be syntax-checked unchanged. */
#ifndef JUNO_WIN_SYS_UTSNAME_H
#define JUNO_WIN_SYS_UTSNAME_H

struct utsname {
	char sysname[65];
	char nodename[65];
	char release[65];
	char version[65];
	char machine[65];
};

int uname(struct utsname *buf);

#endif
