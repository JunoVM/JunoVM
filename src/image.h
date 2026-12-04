/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Local image import: layer extraction and the resolved image of a name. */
#ifndef JUNO_IMAGE_H
#define JUNO_IMAGE_H
#include <stddef.h>

struct juno_image {
	int nlayers;
	char **layers; /* top first */
	char **env;
	int nenv;
	char *cwd;
	char **argv;
	int nargv;
	char *user;
	char digest[72];
};

/* Extract the tar stream tarfd into dirfd, confined to dirfd (RESOLVE_IN_ROOT).
 * compress: NULL, "gzip", "xz" or "zstd" (piped through the host binary).
 * OCI whiteouts become overlay xattr whiteouts for a userxattr mount.
 * Returns 0 or -errno; err gets the reason, or on success a note of skipped
 * entries (device nodes, fifos), else "". */
int juno_tar_extract(int tarfd, int dirfd, const char *compress, char *err, size_t errlen);

int juno_image_resolve(const char *name, struct juno_image *out);
void juno_image_free(struct juno_image *img);

#define JUNO_TAR_MAX_NAME 4096
#define JUNO_TAR_MAX_PAX (1 << 20)
#define JUNO_TAR_MAX_DIRS (1 << 20)

#endif
