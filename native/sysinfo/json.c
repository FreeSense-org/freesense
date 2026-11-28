/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <sys/param.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sysinfo.h"


static char *out;
static size_t out_len, out_cap;

void
fail(void)
{
	_exit(1);
}

void
put(const char *s, size_t n)
{
	if (n > OUTPUT_LIMIT - out_len)
		fail();
	if (out_len + n + 1 > out_cap) {
		size_t cap = out_cap ? out_cap : 4096;
		while (cap < out_len + n + 1)
			cap *= 2;
		char *grown = realloc(out, cap);
		if (grown == NULL)
			fail();
		out = grown;
		out_cap = cap;
	}
	memcpy(out + out_len, s, n);
	out_len += n;
	out[out_len] = '\0';
}

void
putf(const char *fmt, ...)
{
	char tmp[1024];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
	va_end(ap);
	if (n < 0 || (size_t)n >= sizeof(tmp))
		fail();
	put(tmp, (size_t)n);
}

/* JSON string: control bytes and anything that is not valid UTF-8 become \u00XX. */
void
jstr(const char *s)
{
	static const char hex[] = "0123456789abcdef";
	const unsigned char *p = (const unsigned char *)s;

	put("\"", 1);
	while (*p != '\0') {
		unsigned char c = *p;
		int len = 0;

		if (c == '"' || c == '\\') {
			put("\\", 1);
			put((const char *)p, 1);
			p++;
			continue;
		}
		if (c >= 0x20 && c < 0x7f) {
			put((const char *)p, 1);
			p++;
			continue;
		}
		if (c >= 0xc2 && c <= 0xdf && (p[1] & 0xc0) == 0x80)
			len = 2;
		else if (c >= 0xe0 && c <= 0xef && (p[1] & 0xc0) == 0x80 &&
		    (p[2] & 0xc0) == 0x80 && !(c == 0xe0 && p[1] < 0xa0) &&
		    !(c == 0xed && p[1] >= 0xa0))
			len = 3;
		else if (c >= 0xf0 && c <= 0xf4 && (p[1] & 0xc0) == 0x80 &&
		    (p[2] & 0xc0) == 0x80 && (p[3] & 0xc0) == 0x80 &&
		    !(c == 0xf0 && p[1] < 0x90) && !(c == 0xf4 && p[1] >= 0x90))
			len = 4;
		if (len > 0) {
			put((const char *)p, (size_t)len);
			p += len;
			continue;
		}
		put("\\u00", 4);
		put(&hex[c >> 4], 1);
		put(&hex[c & 15], 1);
		p++;
	}
	put("\"", 1);
}

void
jkey(const char *key, int *first)
{
	if (!*first)
		put(",", 1);
	*first = 0;
	jstr(key);
	put(":", 1);
}


void
output_flush(void)
{
	put("\n", 1);
	if (fwrite(out, 1, out_len, stdout) != out_len || fflush(stdout) != 0)
		fail();
}

void
output_truncate(size_t n)
{
	if (n <= out_len) {
		out_len = n;
		if (out != NULL)
			out[out_len] = '\0';
	}
}

size_t
output_used(void)
{
	return out_len;
}
