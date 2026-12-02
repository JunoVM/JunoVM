/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* libFuzzer: control protocol frame framing and reply message decoding. */
#include "../src/internal.h"
#include "../src/json.h"
#include <stdint.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *body = NULL, err[96];
	size_t body_len = 0;
	struct json *msg = NULL;

	if (ctl_parse_frame((const char *)data, size, &body, &body_len))
		return 0;
	if (ctl_decode_json(body, body_len, &msg, err, sizeof err) == 0) {
		ctl_reply_status(msg);
		json_free(msg);
	}
	free(body);
	return 0;
}
