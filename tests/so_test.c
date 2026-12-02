/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* libjuno.so: the public API links and works through the shared library. */
#include <juno.h>
#include <stdio.h>

int main(void)
{
	juno_spec *s = juno_spec_new();
	int ok = s && juno_spec_set_option(s, "net", "none") == 0 &&
		 juno_spec_set_option(s, "no-such-key", "x") != 0;

	juno_spec_free(s);
	printf("%s so_test - spec through libjuno.so\n", ok ? "PASS" : "FAIL");
	return !ok;
}
