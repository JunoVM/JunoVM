/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef JUNO_WIN_SHIM_H
#define JUNO_WIN_SHIM_H

/* Win32 types just enough for `make win-stubs` to syntax-check the stubs on a
 * Linux host without MinGW; unused with a real toolchain. */

#if !defined(_WIN32)
#error "win_shim.h is only included from Windows code (-D_WIN32 with make win-stubs)"
#endif

#if defined(__MINGW32__) || defined(_MSC_VER)
#include <windows.h>	/* the real thing */
#else

/* --- stand-ins, matching the SDK shapes --- */
typedef unsigned long DWORD;
typedef unsigned short WORD;
typedef unsigned char BYTE;
typedef int BOOL;
typedef void *HANDLE;
typedef void *LPVOID;
typedef uintptr_t ULONG_PTR;
typedef intptr_t LONG_PTR;
typedef wchar_t *LPWSTR;

#define TRUE 1
#define FALSE 0
#define WINAPI
#define MAX_PATH 260
#define INVALID_HANDLE_VALUE ((HANDLE)(LONG_PTR)-1)

typedef struct SECURITY_ATTRIBUTES {
	DWORD nLength;
	LPVOID lpSecurityDescriptor;
	BOOL bInheritHandle;
} SECURITY_ATTRIBUTES;

typedef struct OVERLAPPED {
	ULONG_PTR Internal;
	ULONG_PTR InternalHigh;
	union { struct { DWORD Offset, OffsetHigh; } DUMMYSTRUCTNAME; LPVOID Pointer; } DUMMYUNIONNAME;
	HANDLE hEvent;
} OVERLAPPED;

/* sockets: a WinSock descriptor is a distinct type from HANDLE in the SDK */
typedef uintptr_t SOCKET;
#define INVALID_SOCKET ((SOCKET)(uintptr_t)-1)

#endif /* real SDK vs Linux stand-in */
#endif
