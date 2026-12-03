/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Exec into a running qemu guest: frames on the virtio-serial port "juno.exec".
 * A frame is a type byte and a u32 little-endian length, then the payload.
 * Host to guest: RESET (8-byte nonce; the guest kills a running command and echoes the nonce
 * back, so frames of an earlier connection are skipped), EXEC (argv, NUL-terminated strings),
 * STDIN (bytes; an empty one is EOF), SIGNAL (one byte).
 * Guest to host: RESET_ACK (the nonce), STDOUT, STDERR, EXIT (the wait status, i32 LE).
 * One command at a time; the host serializes callers. */
#ifndef JUNO_QEXEC_H
#define JUNO_QEXEC_H

#include <stdint.h>

#define QX_PORT "juno.exec"
#define QX_HDR 5
#define QX_MAX (1u << 20)	/* the largest payload */

enum {
	QX_RESET = 'R', QX_EXEC = 'X', QX_STDIN = 'I', QX_SIGNAL = 'K',
	QX_RESET_ACK = 'r', QX_STDOUT = 'o', QX_STDERR = 'e', QX_EXIT = 'x',
};

static inline void qx_put32(unsigned char *p, uint32_t v)
{
	p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8);
	p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24);
}

static inline uint32_t qx_get32(const unsigned char *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

#endif
