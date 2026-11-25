/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* The library operations that have no single-cell protocol op, as requests to the sub-broker a
 * delegating cell finds at JUNO_BROKER (see docs/delegation.md). */
#include "internal.h"
#include "json.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int call(const char *name, const char *op, struct jbuf *extra, struct json **out)
{
	int fd = ctl_v1_connect(name), rc;

	if (fd < 0)
		return fd;
	if (extra && extra->err)
		rc = -ENOMEM;
	else
		rc = ctl_v1_request(fd, op, extra ? extra->p : NULL, NULL, 0, out, NULL);
	close(fd);
	return rc;
}

static int str_member(struct jbuf *b, const char *key, const char *value)
{
	jb_raw(b, ",\"");
	jb_raw(b, key);
	jb_raw(b, "\":");
	jb_str(b, value, strlen(value));
	return b->err ? -ENOMEM : 0;
}

/* a foreground run: stream the log until the child is gone, then mirror its exit code */
static int follow_to_exit(const char *name)
{
	char text[1024];
	const char *e;
	int rc = juno_cell_logs(name, 1, 1);

	if (rc < 0)
		return rc;
	if (juno_cell_status(name, text, sizeof text) < 0)
		return 0;
	e = strstr(text, "exit=");
	return e ? atoi(e + 5) : 0;
}

int juno_bc_start(const juno_spec *s, const char *name, int detach)
{
	char *text = NULL;
	size_t len = 0;
	FILE *mem = open_memstream(&text, &len);
	struct jbuf b = { 0 };
	int rc;

	if (!mem)
		return -ENOMEM;
	rc = juno_spec_write(s, mem);
	if (fclose(mem) && !rc)
		rc = -EIO;
	if (!rc)
		rc = str_member(&b, "spec", text);
	free(text);
	if (!rc)
		rc = call(name, "start", &b, NULL);
	jb_free(&b);
	if (rc < 0 || detach)
		return rc;
	return follow_to_exit(name);
}

int juno_bc_list(juno_list_ex_fn fn, void *ud)
{
	struct json *reply = NULL;
	const struct json *cells;
	int rc = call(NULL, "list", NULL, &reply);

	if (rc < 0)
		return rc;
	cells = json_get(reply, "cells");
	for (const struct json *c = cells && cells->type == JSON_ARR ? cells->child : NULL; c; c = c->next) {
		const char *name = json_get_str(c, "name"), *state = json_get_str(c, "state");
		long long pid = 0, up = 0, restarts = 0;

		json_get_int(c, "pid", &pid);
		json_get_int(c, "uptime", &up);
		json_get_int(c, "restarts", &restarts);
		if (name)
			fn(name, state ? state : "unknown", (int)pid, (long)up, (int)restarts, "", ud);
	}
	json_free(reply);
	return 0;
}

int juno_bc_remove(const char *name, int force)
{
	struct jbuf b = { 0 };
	int rc;

	jb_raw(&b, force ? ",\"force\":true" : ",\"force\":false");
	rc = call(name, "remove", &b, NULL);
	jb_free(&b);
	return rc;
}

int juno_bc_snapshot(const char *name, const char *tag, uint64_t *size)
{
	struct jbuf b = { 0 };
	struct json *reply = NULL;
	long long n = 0;
	int rc = str_member(&b, "tag", tag);

	if (!rc)
		rc = call(name, "snapshot", &b, &reply);
	jb_free(&b);
	if (rc < 0)
		return rc;
	json_get_int(reply, "size", &n);
	if (size)
		*size = n;
	json_free(reply);
	return 0;
}

static int tag_op(const char *name, const char *op, const char *tag)
{
	struct jbuf b = { 0 };
	int rc = str_member(&b, "tag", tag);

	if (!rc)
		rc = call(name, op, &b, NULL);
	jb_free(&b);
	return rc;
}

int juno_bc_restore(const char *name, const char *tag) { return tag_op(name, "restore", tag); }
int juno_bc_snapshot_rm(const char *name, const char *tag) { return tag_op(name, "snapshot_rm", tag); }

int juno_bc_snapshot_list(const char *name, juno_snapshot_fn fn, void *ud)
{
	struct json *reply = NULL;
	const struct json *list;
	int rc = call(name, "snapshots", NULL, &reply);

	if (rc < 0)
		return rc;
	list = json_get(reply, "snapshots");
	for (const struct json *e = list && list->type == JSON_ARR ? list->child : NULL; e; e = e->next) {
		struct juno_snapshot_info info = { 0 };
		const char *tag = json_get_str(e, "tag"), *hash = json_get_str(e, "spec_hash");
		const struct json *inc = json_get(e, "include");
		const char *incs[32];
		long long created = 0, size = 0;

		if (!tag)
			continue;
		json_get_int(e, "created", &created);
		json_get_int(e, "size", &size);
		snprintf(info.tag, sizeof info.tag, "%s", tag);
		snprintf(info.spec_hash, sizeof info.spec_hash, "%s", hash ? hash : "");
		info.created = created;
		info.size = size;
		for (const struct json *i = inc && inc->type == JSON_ARR ? inc->child : NULL; i && info.ninclude < 32; i = i->next) {
			if (i->type == JSON_STR)
				incs[info.ninclude++] = i->s;
		}
		info.include = incs;
		fn(&info, ud);
	}
	json_free(reply);
	return 0;
}

/* drop "argv = " lines: what is left must be the untouched defaults */
static void strip_argv(char *text)
{
	char *r = text, *w = text;

	while (*r) {
		size_t n = strcspn(r, "\n");
		size_t take = r[n] ? n + 1 : n;

		if (strncmp(r, "argv = ", 7)) {
			memmove(w, r, take);
			w += take;
		}
		r += take;
	}
	*w = 0;
}

static char *spec_text(const juno_spec *s)
{
	char *text = NULL;
	size_t len = 0;
	FILE *mem = open_memstream(&text, &len);

	if (!mem)
		return NULL;
	juno_spec_write(s, mem);
	fclose(mem);
	return text;
}

/* Inside a cell the forked child's spec is the host's business: only -d and a command can change. */
int juno_bc_fork(const char *name, const char *tag, const char *newname, int detach,
	int (*adjust)(juno_spec *, int *detach, void *), void *ud)
{
	juno_spec *blank = juno_spec_new();
	struct jbuf b = { 0 };
	char *before = NULL, *after = NULL;
	int rc = 0;

	if (!blank)
		return -ENOMEM;
	before = spec_text(blank);
	if (adjust)
		rc = adjust(blank, &detach, ud);
	after = spec_text(blank);
	if (!rc && (!before || !after))
		rc = -ENOMEM;
	if (!rc) {
		strip_argv(before);
		strip_argv(after);
		if (strcmp(before, after)) {
			juno_seterr("inside a cell, fork takes only -d and a command; other options are fixed by the original spec");
			rc = -ENOTSUP;
		}
	}
	if (!rc) {
		rc = str_member(&b, "tag", tag);
		if (!rc)
			rc = str_member(&b, "new", newname);
	}
	if (!rc && blank->argv) {
		jb_raw(&b, ",\"argv\":[");
		for (int i = 0; blank->argv[i]; i++) {
			if (i)
				jb_raw(&b, ",");
			jb_str(&b, blank->argv[i], strlen(blank->argv[i]));
		}
		jb_raw(&b, "]");
	}
	free(before);
	free(after);
	juno_spec_free(blank);
	if (!rc)
		rc = call(name, "fork", &b, NULL);
	jb_free(&b);
	if (rc < 0 || detach)
		return rc;
	return follow_to_exit(newname);
}
