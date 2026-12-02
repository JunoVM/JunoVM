/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Shim: linux/filter.h for the MinGW cross syntax check (make win-core).
 * The portable core only names struct sock_filter (src/ns/ns.h:108). */
#ifndef JUNO_WIN_LINUX_FILTER_H
#define JUNO_WIN_LINUX_FILTER_H

struct sock_filter {		/* ABI-stable layout of a BPF instruction */
	unsigned short code;
	unsigned char jt;
	unsigned char jf;
	unsigned int k;
};

struct sock_fprog {
	unsigned short len;
	struct sock_filter *filter;
};

#endif
