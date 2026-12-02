/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* libFuzzer: policy file parser. */
#include "../src/internal.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct juno_policy *p = NULL;
	char *text = malloc(size + 1);

	if (!text)
		return 0;
	memcpy(text, data, size);
	text[size] = 0;
	/* C-string entry: an embedded NUL truncates, as for every caller */
	juno_policy_parse_text(text, "fuzz", &p);
	juno_policy_free(p);
	free(text);
	return 0;
}
