/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "json.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct parser {
	const unsigned char *p, *end, *start;
	int depth_max, nodes_left;
	char *err;
	size_t errlen;
	int rc;
};

static int fail(struct parser *ps, int rc, const char *msg)
{
	if (!ps->rc) {
		ps->rc = rc;
		snprintf(ps->err, ps->errlen, "%s at byte %zu", msg, (size_t)(ps->p - ps->start));
	}
	return -1;
}

static struct json *new_node(struct parser *ps, enum json_type type)
{
	struct json *n;

	if (ps->nodes_left-- <= 0) {
		fail(ps, -E2BIG, "too many values");
		return NULL;
	}
	n = calloc(1, sizeof *n);
	if (!n)
		fail(ps, -ENOMEM, "out of memory");
	else
		n->type = type;
	return n;
}

static void skip_ws(struct parser *ps)
{
	while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r'))
		ps->p++;
}

static int hex4(const unsigned char *p, unsigned *out)
{
	unsigned v = 0;

	for (int i = 0; i < 4; i++) {
		unsigned char c = p[i];

		v <<= 4;
		if (c >= '0' && c <= '9')
			v |= c - '0';
		else if (c >= 'a' && c <= 'f')
			v |= c - 'a' + 10;
		else if (c >= 'A' && c <= 'F')
			v |= c - 'A' + 10;
		else
			return -1;
	}
	*out = v;
	return 0;
}

static size_t put_utf8(char *out, unsigned cp)
{
	if (cp < 0x80) {
		out[0] = cp;
		return 1;
	}
	if (cp < 0x800) {
		out[0] = 0xc0 | (cp >> 6);
		out[1] = 0x80 | (cp & 0x3f);
		return 2;
	}
	if (cp < 0x10000) {
		out[0] = 0xe0 | (cp >> 12);
		out[1] = 0x80 | ((cp >> 6) & 0x3f);
		out[2] = 0x80 | (cp & 0x3f);
		return 3;
	}
	out[0] = 0xf0 | (cp >> 18);
	out[1] = 0x80 | ((cp >> 12) & 0x3f);
	out[2] = 0x80 | ((cp >> 6) & 0x3f);
	out[3] = 0x80 | (cp & 0x3f);
	return 4;
}

/* Length of a valid UTF-8 sequence at p (no overlongs, surrogates or > U+10FFFF), else 0. */
static int utf8_len(const unsigned char *p, const unsigned char *end)
{
	unsigned char c = p[0];

	if (c < 0x80)
		return 1;
	if (c >= 0xc2 && c <= 0xdf)
		return end - p >= 2 && (p[1] & 0xc0) == 0x80 ? 2 : 0;
	if (c >= 0xe0 && c <= 0xef) {
		if (end - p < 3 || (p[1] & 0xc0) != 0x80 || (p[2] & 0xc0) != 0x80)
			return 0;
		if (c == 0xe0 && p[1] < 0xa0)
			return 0;
		if (c == 0xed && p[1] > 0x9f)
			return 0;
		return 3;
	}
	if (c >= 0xf0 && c <= 0xf4) {
		if (end - p < 4 || (p[1] & 0xc0) != 0x80 || (p[2] & 0xc0) != 0x80 || (p[3] & 0xc0) != 0x80)
			return 0;
		if (c == 0xf0 && p[1] < 0x90)
			return 0;
		if (c == 0xf4 && p[1] > 0x8f)
			return 0;
		return 4;
	}
	return 0;
}

/* Parses a string at the opening quote; *out is malloc'd, NUL-terminated. */
static int parse_string(struct parser *ps, char **out, size_t *outlen)
{
	size_t cap = (size_t)(ps->end - ps->p) + 1, n = 0;
	char *buf = malloc(cap);

	if (!buf)
		return fail(ps, -ENOMEM, "out of memory");
	ps->p++;
	for (;;) {
		unsigned char c;

		if (ps->p >= ps->end) {
			free(buf);
			return fail(ps, -EINVAL, "unterminated string");
		}
		c = *ps->p;
		if (c == '"') {
			ps->p++;
			break;
		}
		if (c < 0x20) {
			free(buf);
			return fail(ps, -EINVAL, "control character in string");
		}
		if (c == '\\') {
			unsigned cp;

			if (ps->end - ps->p < 2) {
				free(buf);
				return fail(ps, -EINVAL, "bad escape");
			}
			c = ps->p[1];
			ps->p += 2;
			switch (c) {
			case '"': case '\\': case '/': buf[n++] = c; break;
			case 'b': buf[n++] = '\b'; break;
			case 'f': buf[n++] = '\f'; break;
			case 'n': buf[n++] = '\n'; break;
			case 'r': buf[n++] = '\r'; break;
			case 't': buf[n++] = '\t'; break;
			case 'u':
				if (ps->end - ps->p < 4 || hex4(ps->p, &cp) < 0)
					goto bad;
				ps->p += 4;
				if (cp >= 0xd800 && cp <= 0xdbff) {
					unsigned lo;

					if (ps->end - ps->p < 6 || ps->p[0] != '\\' || ps->p[1] != 'u' ||
					    hex4(ps->p + 2, &lo) < 0 || lo < 0xdc00 || lo > 0xdfff)
						goto bad;
					ps->p += 6;
					cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
				} else if (cp >= 0xdc00 && cp <= 0xdfff) {
					goto bad;
				}
				if (cp == 0)
					goto bad;
				n += put_utf8(buf + n, cp);
				break;
			default:
bad:
				free(buf);
				return fail(ps, -EINVAL, "bad escape");
			}
			continue;
		}
		{
			int l = utf8_len(ps->p, ps->end);

			if (!l) {
				free(buf);
				return fail(ps, -EINVAL, "invalid UTF-8");
			}
			memcpy(buf + n, ps->p, l);
			n += l;
			ps->p += l;
		}
	}
	buf[n] = 0;
	*out = buf;
	if (outlen)
		*outlen = n;
	return 0;
}

static int parse_number(struct parser *ps, struct json *node)
{
	const unsigned char *start = ps->p, *p = ps->p;
	int is_int = 1;
	char tmp[64];
	size_t len;

	if (*p == '-')
		p++;
	if (p >= ps->end || *p < '0' || *p > '9')
		return fail(ps, -EINVAL, "bad number");
	if (*p == '0') {
		p++;
		if (p < ps->end && *p >= '0' && *p <= '9')
			return fail(ps, -EINVAL, "leading zero");
	} else {
		while (p < ps->end && *p >= '0' && *p <= '9')
			p++;
	}
	if (p < ps->end && *p == '.') {
		is_int = 0;
		p++;
		if (p >= ps->end || *p < '0' || *p > '9')
			return fail(ps, -EINVAL, "bad number");
		while (p < ps->end && *p >= '0' && *p <= '9')
			p++;
	}
	if (p < ps->end && (*p == 'e' || *p == 'E')) {
		is_int = 0;
		p++;
		if (p < ps->end && (*p == '+' || *p == '-'))
			p++;
		if (p >= ps->end || *p < '0' || *p > '9')
			return fail(ps, -EINVAL, "bad number");
		while (p < ps->end && *p >= '0' && *p <= '9')
			p++;
	}
	len = p - start;
	if (len >= sizeof tmp)
		return fail(ps, -EINVAL, "number too long");
	memcpy(tmp, start, len);
	tmp[len] = 0;
	ps->p = p;
	node->d = strtod(tmp, NULL);
	if (is_int) {
		errno = 0;
		node->i = strtoll(tmp, NULL, 10);
		if (errno == ERANGE)
			is_int = 0;
	}
	node->type = is_int ? JSON_INT : JSON_NUM;
	return 0;
}

static struct json *parse_value(struct parser *ps, int depth);

static int expect_word(struct parser *ps, const char *word)
{
	size_t n = strlen(word);

	if ((size_t)(ps->end - ps->p) < n || memcmp(ps->p, word, n))
		return fail(ps, -EINVAL, "bad literal");
	ps->p += n;
	return 0;
}

static struct json *parse_container(struct parser *ps, int depth, int is_obj)
{
	struct json *node, *tail = NULL;
	unsigned char close = is_obj ? '}' : ']';

	if (depth >= ps->depth_max) {
		fail(ps, -E2BIG, "nesting too deep");
		return NULL;
	}
	if (!(node = new_node(ps, is_obj ? JSON_OBJ : JSON_ARR)))
		return NULL;
	ps->p++;
	skip_ws(ps);
	if (ps->p < ps->end && *ps->p == close) {
		ps->p++;
		return node;
	}
	for (;;) {
		struct json *item;
		char *key = NULL;

		skip_ws(ps);
		if (is_obj) {
			if (ps->p >= ps->end || *ps->p != '"') {
				fail(ps, -EINVAL, "expected member name");
				goto err;
			}
			if (parse_string(ps, &key, NULL) < 0)
				goto err;
			for (struct json *c = node->child; c; c = c->next) {
				if (!strcmp(c->key, key)) {
					free(key);
					fail(ps, -EINVAL, "duplicate key");
					goto err;
				}
			}
			skip_ws(ps);
			if (ps->p >= ps->end || *ps->p != ':') {
				free(key);
				fail(ps, -EINVAL, "expected ':'");
				goto err;
			}
			ps->p++;
		}
		item = parse_value(ps, depth + 1);
		if (!item) {
			free(key);
			goto err;
		}
		item->key = key;
		if (tail)
			tail->next = item;
		else
			node->child = item;
		tail = item;
		skip_ws(ps);
		if (ps->p < ps->end && *ps->p == ',') {
			ps->p++;
			continue;
		}
		if (ps->p < ps->end && *ps->p == close) {
			ps->p++;
			return node;
		}
		fail(ps, -EINVAL, "expected ',' or closing bracket");
		goto err;
	}
err:
	json_free(node);
	return NULL;
}

static struct json *parse_value(struct parser *ps, int depth)
{
	struct json *node;

	skip_ws(ps);
	if (ps->p >= ps->end) {
		fail(ps, -EINVAL, "unexpected end");
		return NULL;
	}
	switch (*ps->p) {
	case '{':
		return parse_container(ps, depth, 1);
	case '[':
		return parse_container(ps, depth, 0);
	case '"':
		if (!(node = new_node(ps, JSON_STR)))
			return NULL;
		if (parse_string(ps, &node->s, &node->len) < 0) {
			json_free(node);
			return NULL;
		}
		return node;
	case 't': case 'f': case 'n': {
		const char *word = *ps->p == 't' ? "true" : *ps->p == 'f' ? "false" : "null";

		if (!(node = new_node(ps, *ps->p == 'n' ? JSON_NULL : JSON_BOOL)))
			return NULL;
		node->b = *ps->p == 't';
		if (expect_word(ps, word) < 0) {
			json_free(node);
			return NULL;
		}
		return node;
	}
	default:
		if (*ps->p != '-' && (*ps->p < '0' || *ps->p > '9')) {
			fail(ps, -EINVAL, "unexpected character");
			return NULL;
		}
		if (!(node = new_node(ps, JSON_INT)))
			return NULL;
		if (parse_number(ps, node) < 0) {
			json_free(node);
			return NULL;
		}
		return node;
	}
}

int json_parse(const char *text, size_t len, const struct json_limits *limits,
	struct json **out, char *err, size_t errlen)
{
	struct parser ps = { .p = (const unsigned char *)text, .end = (const unsigned char *)text + len, .start = (const unsigned char *)text,
		.depth_max = JSON_DEPTH_CAP, .nodes_left = 100000, .err = err, .errlen = errlen };
	struct json *root;
	char dummy[1];

	if (!err) {
		ps.err = dummy;
		ps.errlen = 0;
	}
	if (limits) {
		if (limits->depth > 0 && limits->depth < JSON_DEPTH_CAP)
			ps.depth_max = limits->depth;
		if (limits->nodes > 0)
			ps.nodes_left = limits->nodes;
		if (limits->size && len > limits->size) {
			snprintf(ps.err, ps.errlen, "input too large");
			return -E2BIG;
		}
	}
	*out = NULL;
	root = parse_value(&ps, 0);
	if (root) {
		skip_ws(&ps);
		if (ps.p != ps.end) {
			fail(&ps, -EINVAL, "trailing data");
			json_free(root);
			root = NULL;
		}
	}
	if (!root)
		return ps.rc ? ps.rc : -EINVAL;
	*out = root;
	return 0;
}

void json_free(struct json *value)
{
	while (value) {
		struct json *next = value->next;

		json_free(value->child);	/* depth is bounded by the parse limit */
		free(value->s);
		free(value->key);
		free(value);
		value = next;
	}
}

const struct json *json_get(const struct json *object, const char *key)
{
	if (!object || object->type != JSON_OBJ)
		return NULL;
	for (const struct json *c = object->child; c; c = c->next) {
		if (!strcmp(c->key, key))
			return c;
	}
	return NULL;
}

const char *json_get_str(const struct json *object, const char *key)
{
	const struct json *v = json_get(object, key);

	return v && v->type == JSON_STR ? v->s : NULL;
}

int json_get_int(const struct json *object, const char *key, long long *out)
{
	const struct json *v = json_get(object, key);

	if (!v || v->type != JSON_INT)
		return 0;
	*out = v->i;
	return 1;
}

/* --- writer --- */

static void jb_grow(struct jbuf *b, size_t extra)
{
	if (b->err)
		return;
	if (b->len + extra + 1 > b->cap) {
		size_t cap = b->cap ? b->cap : 128;
		char *p;

		while (cap < b->len + extra + 1)
			cap *= 2;
		if (!(p = realloc(b->p, cap))) {
			b->err = 1;
			return;
		}
		b->p = p;
		b->cap = cap;
	}
}

void jb_raw(struct jbuf *b, const char *text)
{
	size_t n = strlen(text);

	jb_grow(b, n);
	if (b->err)
		return;
	memcpy(b->p + b->len, text, n + 1);
	b->len += n;
}

void jb_str(struct jbuf *b, const char *text, size_t len)
{
	jb_grow(b, len * 6 + 2);
	if (b->err)
		return;
	b->p[b->len++] = '"';
	for (size_t i = 0; i < len; i++) {
		unsigned char c = text[i];

		if (c == '"' || c == '\\') {
			b->p[b->len++] = '\\';
			b->p[b->len++] = c;
		} else if (c < 0x20) {
			b->len += sprintf(b->p + b->len, "\\u%04x", c);
		} else {
			b->p[b->len++] = c;
		}
	}
	b->p[b->len++] = '"';
	b->p[b->len] = 0;
}

void jb_int(struct jbuf *b, long long v)
{
	char tmp[32];

	snprintf(tmp, sizeof tmp, "%lld", v);
	jb_raw(b, tmp);
}

void jb_free(struct jbuf *b)
{
	free(b->p);
	*b = (struct jbuf){ 0 };
}
