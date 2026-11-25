/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* Corpus checks and a seeded mutation fuzz of the in-tree JSON parser. */
#include "../src/json.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures, checks;

static void expect(const char *text, int ok, const char *what)
{
	struct json *v = NULL;
	char err[96];
	int rc = json_parse(text, strlen(text), NULL, &v, err, sizeof err);

	checks++;
	if ((rc == 0) != ok) {
		printf("FAIL json-corpus - %s: %s (rc=%d)\n", what, text, rc);
		failures++;
	}
	json_free(v);
}

static uint64_t rng = 0x9e3779b97f4a7c15ull;
static uint32_t next(void)
{
	rng ^= rng << 13;
	rng ^= rng >> 7;
	rng ^= rng << 17;
	return rng >> 16;
}

int main(void)
{
	static const char *const seeds[] = {
		"{\"v\":1,\"caps\":[\"a\",\"b\"]}", "{\"id\":7,\"op\":\"exec\",\"argv\":[\"sh\",\"-c\",\"x\\n\\u00e9\\ud83d\\ude00\"]}",
		"[1,-2,3.5,1e9,true,false,null,{\"k\":{}}]", "\"s\"", "  {\"a\" : [ ] }  ",
	};
	struct json_limits lim = { .depth = 8, .size = 4096, .nodes = 256 };
	char big[100000];

	expect("{}", 1, "empty object");
	expect("[1,2,3]", 1, "array");
	expect("\"\\u00e9\\ud83d\\ude00\"", 1, "escapes and surrogate pair");
	expect("-0.5e+3", 1, "number");
	expect("", 0, "empty");
	expect("{", 0, "open");
	expect("{\"a\":1,}", 0, "trailing comma");
	expect("[1,]", 0, "trailing comma array");
	expect("{\"a\":1,\"a\":2}", 0, "duplicate key");
	expect("{a:1}", 0, "bare key");
	expect("01", 0, "leading zero");
	expect("+1", 0, "plus sign");
	expect("1.", 0, "dangling dot");
	expect(".5", 0, "no integer part");
	expect("NaN", 0, "NaN");
	expect("'x'", 0, "single quotes");
	expect("\"a\nb\"", 0, "raw newline");
	expect("\"\\u0000\"", 0, "NUL escape");
	expect("\"\\ud800\"", 0, "lone high surrogate");
	expect("\"\\udc00\"", 0, "lone low surrogate");
	expect("\"\\x\"", 0, "bad escape");
	expect("\"\xff\"", 0, "invalid UTF-8");
	expect("\"\xc0\x80\"", 0, "overlong UTF-8");
	expect("\"\xed\xa0\x80\"", 0, "UTF-8 surrogate");
	expect("{} x", 0, "trailing data");
	expect("truee", 0, "bad literal");

	{	/* limits */
		struct json *v = NULL;
		char err[96];
		int rc;

		memset(big, '[', 50);
		memset(big + 50, ']', 50);
		rc = json_parse(big, 100, &lim, &v, err, sizeof err);
		checks++;
		if (rc != -E2BIG) { printf("FAIL json-depth - rc=%d\n", rc); failures++; }
		json_free(v);

		memset(big, '[', 100000 / 2);
		memset(big + 50000, ']', 50000);
		v = NULL;
		rc = json_parse(big, sizeof big, NULL, &v, err, sizeof err);
		checks++;
		if (rc != -E2BIG) { printf("FAIL json-depth-default - rc=%d\n", rc); failures++; }
		json_free(v);

		memset(big, ' ', sizeof big);
		big[0] = '1';
		v = NULL;
		rc = json_parse(big, sizeof big, &lim, &v, err, sizeof err);
		checks++;
		if (rc != -E2BIG) { printf("FAIL json-size - rc=%d\n", rc); failures++; }
		json_free(v);

		big[0] = '[';
		for (int i = 0; i < 300; i++)
			memcpy(big + 1 + i * 2, "1,", 2);
		memcpy(big + 601, "1]", 2);
		v = NULL;
		rc = json_parse(big, 603, &lim, &v, err, sizeof err);
		checks++;
		if (rc != -E2BIG) { printf("FAIL json-nodes - rc=%d\n", rc); failures++; }
		json_free(v);
	}

	{	/* writer output must parse back to the same bytes */
		struct jbuf b = { 0 };
		struct json *v = NULL;
		char raw[128];

		for (int i = 0; i < 127; i++)
			raw[i] = i + 1;
		raw[127] = 0;
		jb_str(&b, raw, 127);
		checks++;
		if (json_parse(b.p, b.len, NULL, &v, NULL, 0) != 0 || v->type != JSON_STR || v->len != 127 ||
		    memcmp(v->s, raw, 127)) {
			printf("FAIL json-writer - escaped string does not round-trip\n");
			failures++;
		}
		json_free(v);
		jb_free(&b);
	}

	{	/* mutation fuzz: nothing may crash or leak; limits keep it cheap */
		long iterations = 300000, accepted = 0;

		for (long n = 0; n < iterations; n++) {
			char buf[160];
			size_t len;
			struct json *v = NULL;

			if (n % 5 == 0) {
				len = next() % sizeof buf;
				for (size_t i = 0; i < len; i++)
					buf[i] = next();
			} else {
				const char *seed = seeds[next() % (sizeof seeds / sizeof *seeds)];

				len = strlen(seed);
				memcpy(buf, seed, len);
				for (int m = next() % 4; m >= 0; m--) {
					size_t at = next() % (len + 1);

					switch (next() % 4) {
					case 0: if (len) buf[at % len] = next(); break;
					case 1: if (len < sizeof buf) { memmove(buf + at + 1, buf + at, len - at); buf[at] = "{}[]\",:\\u-0e."[next() % 14]; len++; } break;
					case 2: if (len) { memmove(buf + at % len, buf + at % len + 1, len - at % len - 1); len--; } break;
					default: len = at; break;
					}
				}
			}
			if (json_parse(buf, len, &lim, &v, NULL, 0) == 0)
				accepted++;
			json_free(v);
		}
		checks++;
		printf("PASS json-fuzz - %ld mutated and random inputs, %ld accepted, no crash\n", iterations, accepted);
	}

	if (failures) {
		printf("FAIL json-parser - %d of %d checks failed\n", failures, checks);
		return 1;
	}
	printf("PASS json-parser - %d corpus and limit checks\n", checks);
	return 0;
}
