/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef JUNO_JSON_H
#define JUNO_JSON_H
#include <stdbool.h>
#include <stddef.h>

/* Strict RFC 8259 subset: UTF-8 only, no NUL in strings, no duplicate keys, no trailing data. */
enum json_type { JSON_NULL, JSON_BOOL, JSON_INT, JSON_NUM, JSON_STR, JSON_ARR, JSON_OBJ };

struct json {
	enum json_type type;
	bool b;
	long long i;		/* JSON_INT */
	double d;		/* JSON_NUM (JSON_INT also fills it) */
	char *s;		/* JSON_STR, NUL-terminated */
	size_t len;		/* JSON_STR byte length */
	char *key;		/* member name when inside an object */
	struct json *child, *next;
};

struct json_limits {
	int depth;		/* nesting; clamped to JSON_DEPTH_CAP */
	size_t size;		/* input bytes */
	int nodes;		/* total values */
};
#define JSON_DEPTH_CAP 64

/* 0 on success; -EINVAL for malformed input, -E2BIG when a limit is hit (message in err). */
int json_parse(const char *text, size_t len, const struct json_limits *limits,
	struct json **out, char *err, size_t errlen);
void json_free(struct json *value);

const struct json *json_get(const struct json *object, const char *key);
const char *json_get_str(const struct json *object, const char *key);
/* 1 when the member exists and is an integer, else 0 */
int json_get_int(const struct json *object, const char *key, long long *out);

/* Growing output buffer. */
struct jbuf {
	char *p;
	size_t len, cap;
	int err;
};
void jb_raw(struct jbuf *b, const char *text);
void jb_str(struct jbuf *b, const char *text, size_t len);	/* quoted and escaped */
void jb_int(struct jbuf *b, long long v);
void jb_free(struct jbuf *b);

#endif
