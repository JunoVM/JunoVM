/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* libFuzzer: subuid/subgid line parsing, fed exactly as fgets would deliver it. */
#include "../src/ns/ns.h"
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char line[256];
	unsigned long start = 0, count = 0;
	size_t at = 0;

	while (at < size) {
		size_t n = 0;

		while (at + n < size && n < sizeof line - 1 && data[at + n] != '\n')
			n++;
		if (at + n < size && n < sizeof line - 1)
			n++;	/* fgets keeps the newline */
		memcpy(line, data + at, n);
		line[n] = 0;
		juno_subid_line(line, "fuzz", "1000", &start, &count);
		at += n;
	}
	return 0;
}
