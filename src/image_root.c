/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* root = image:NAME at start: the image layers become overlay lowers under the spec's own layers,
 * its env, cwd and argv fill only what the spec leaves unset. */
#include "internal.h"
#include "image.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int has_env(const juno_spec *spec, const char *kv)
{
	size_t n = strcspn(kv, "=");

	for (int i = 0; i < spec->nenv; i++)
		if (!strncmp(spec->env[i], kv, n) && spec->env[i][n] == '=')
			return 1;
	return 0;
}

int juno_image_user_is_root(const char *user)
{
	return !user || !*user || !strcmp(user, "root") || !strcmp(user, "0") ||
	       !strcmp(user, "0:0") || !strcmp(user, "root:root");
}

int juno_image_expand(const juno_spec *spec, juno_spec **out, char **tmp_upper)
{
	struct juno_image img;
	juno_spec *s;
	char **layers;
	int nlayers, rc;

	*out = NULL;
	*tmp_upper = NULL;
	rc = juno_image_resolve(spec->image, &img);
	if (rc) {
		if (rc != -ENOENT && rc != -EINVAL && rc != -ENOMEM)
			juno_seterr("root = image:%s: %s", spec->image, strerror(-rc));
		return rc;
	}
	s = juno_spec_dup(spec);
	if (!s) {
		juno_image_free(&img);
		return -ENOMEM;
	}
	/* the image's user becomes the spec's userspec: an explicit userspec (or user) wins,
	 * else it needs a full idmap to run as somebody else, and cannot keep capabilities */
	if (!juno_image_user_is_root(img.user) && !s->userspec[0] && !s->user_set) {
		const char *key = s->keepcaps ? "keep-cap" : s->mount_ok ? "mount" :
				  s->nesting ? "nesting" : NULL;
		char why[200];

		if (key) {
			juno_seterr("image %s: image user %s conflicts with %s; set userspec = 0 to run as root",
				    spec->image, img.user, key);
			rc = -EINVAL;
			goto fail;
		}
		if (juno_idmap_full_available(why, sizeof why)) {
			snprintf(s->userspec, sizeof s->userspec, "%s", img.user);
			s->idmap_full = true;
		} else {
			fprintf(stderr, "juno: image %s: user %s needs a subuid range (idmap = full), "
				"running as the cell user\n", spec->image, img.user);
		}
	}
	if (!s->root_path) {	/* an unnamed cell: a temporary upper, removed with the cell */
		const char *tmp = getenv("TMPDIR");
		char dir[4096];

		snprintf(dir, sizeof dir, "%s/juno-img-XXXXXX", tmp && *tmp == '/' ? tmp : "/tmp");
		if (!mkdtemp(dir)) {
			rc = -errno;
			juno_seterr("image upper %s: %s", dir, strerror(errno));
			goto fail;
		}
		*tmp_upper = strdup(dir);
		strcat(dir, "/upper");
		s->root_path = strdup(dir);
		if (!*tmp_upper || !s->root_path) {
			rc = -ENOMEM;
			goto fail;
		}
	}
	/* the spec's layers (a fork's snapshot) stay on top of the image */
	layers = s->layers;
	nlayers = s->nlayers;
	s->layers = NULL;
	s->nlayers = 0;
	rc = 0;
	for (int i = 0; i < nlayers && !rc; i++)
		rc = juno_spec_add_layer(s, layers[i]);
	for (int i = 0; i < img.nlayers && !rc; i++)
		rc = juno_spec_add_layer(s, img.layers[i]);
	for (int i = 0; i < nlayers; i++)
		free(layers[i]);
	free(layers);
	for (int i = 0; i < img.nenv && !rc; i++) {
		char *eq = strchr(img.env[i], '=');

		if (!eq || eq == img.env[i] || has_env(s, img.env[i]))
			continue;
		*eq = 0;
		rc = juno_spec_set_env(s, img.env[i], eq + 1);
		*eq = '=';
	}
	if (!rc && !s->cwd && img.cwd)
		rc = juno_spec_set_cwd(s, img.cwd);
	if (!rc && (!s->argv || !s->argv[0]) && img.nargv)
		rc = juno_spec_set_argv(s, img.argv);
	if (rc)
		goto fail;
	s->root_kind = JUNO_ROOT_OVERLAY;
	free(s->image);
	s->image = NULL;
	juno_image_free(&img);
	*out = s;
	return 0;
fail:
	juno_image_free(&img);
	juno_spec_free(s);
	if (*tmp_upper) {
		juno_rmtree(*tmp_upper);
		free(*tmp_upper);
		*tmp_upper = NULL;
	}
	return rc;
}
