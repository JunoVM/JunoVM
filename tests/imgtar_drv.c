/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* imgtar_drv DIR [gzip|xz|zstd] < TAR: run juno_tar_extract, print the result. */
#include "../src/image.h"
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	char err[512];
	int d, r;

	if (argc < 2)
		return 2;
	d = open(argv[1], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (d < 0) {
		perror(argv[1]);
		return 2;
	}
	r = juno_tar_extract(0, d, argc > 2 ? argv[2] : NULL, err, sizeof(err));
	printf("rc=%d %s\n", r, err);
	return r ? 1 : 0;
}
