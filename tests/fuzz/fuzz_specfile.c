/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* libFuzzer: spec file parser ("key = value" lines). */
#include "../src/internal.h"
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	juno_spec *spec = NULL;

	juno_spec_parse_text((const char *)data, size, "fuzz", &spec);
	juno_spec_free(spec);
	return 0;
}
