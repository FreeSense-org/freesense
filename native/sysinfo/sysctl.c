/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <kenv.h>
#include <sys/time.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <netinet/in.h>
#include <vm/vm_param.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <ifaddrs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "sysinfo.h"

#define MAX_ARRAY	4096


static const char *const allowed_prefixes[] = {
	"kern.", "hw.", "vm.", "net.", "dev.", "machdep.",
};
static const char *const denied_fragments[] = {
	"key", "secret", "password", "random", "uuid", "hostid", "entropy",
};

static int
denied_name(const char *name)
{
	size_t i;

	for (i = 0; i < nitems(denied_fragments); i++)
		if (strstr(name, denied_fragments[i]) != NULL)
			return 1;
	return 0;
}

/*
 * Name grammar [a-z][a-z0-9._-]{0,63}; a '%' is accepted only as the first character of the last
 * dotted component (dev.em.0.%desc). The name must start with an allowed prefix; for a tree
 * prefix the prefix plus a dot must.
 */
static int
name_allowed(const char *name, int tree)
{
	size_t i, len = strlen(name);
	char dotted[NAME_LIMIT + 2];

	if (len == 0 || len > NAME_LIMIT || !islower((unsigned char)name[0]))
		return 0;
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)name[i];
		if (c == '%') {
			if (i == 0 || name[i - 1] != '.' || strchr(name + i, '.') != NULL)
				return 0;
		} else if (!(islower(c) || isdigit(c) || c == '.' || c == '_' || c == '-'))
			return 0;
	}
	if (strstr(name, "..") != NULL || name[len - 1] == '.')
		return 0;
	/* The one security.* name that is readable: whether this system runs in a jail. */
	if (!tree && strcmp(name, "security.jail.jailed") == 0)
		return 1;
	snprintf(dotted, sizeof(dotted), "%s%s", name, tree ? "." : "");
	for (i = 0; i < nitems(allowed_prefixes); i++)
		if (strncmp(dotted, allowed_prefixes[i], strlen(allowed_prefixes[i])) == 0)
			break;
	if (i == nitems(allowed_prefixes))
		return 0;
	return !denied_name(name);
}

/* One number, or an array of numbers of one width, as a JSON scalar or list. */
static int
emit_numbers(const int *mib, size_t miblen, size_t width, int is_signed, int strict)
{
	size_t len = 0, count, i;
	unsigned char *buf;

	if (sysctl(mib, (u_int)miblen, NULL, &len, NULL, 0) != 0 || len == 0 || len % width != 0 ||
	    len > MAX_ARRAY * width)
		return -1;
	len += width;
	buf = malloc(len);
	if (buf == NULL)
		fail();
	if (sysctl(mib, (u_int)miblen, buf, &len, NULL, 0) != 0 || len == 0 || len % width != 0 ||
	    len > MAX_ARRAY * width) {
		free(buf);
		return -1;
	}
	count = len / width;
	/*
	 * Tree rows must survive a PHP integer: an unsigned 64-bit value above INT64_MAX is a decimal
	 * string when it stands alone and is skipped inside a list.
	 */
	if (strict && width == 8 && !is_signed)
		for (i = 0; i < count; i++)
			if (((uint64_t *)(void *)buf)[i] > (uint64_t)INT64_MAX) {
				if (count == 1) {
					putf("\"%ju\"", (uintmax_t)((uint64_t *)(void *)buf)[0]);
					free(buf);
					return 0;
				}
				free(buf);
				return -1;
			}
	if (count > 1)
		put("[", 1);
	for (i = 0; i < count; i++) {
		if (i > 0)
			put(",", 1);
		switch (width) {
		case 1:
			if (is_signed)
				putf("%d", (int)((int8_t *)buf)[i]);
			else
				putf("%u", (unsigned int)buf[i]);
			break;
		case 2:
			if (is_signed)
				putf("%d", (int)((int16_t *)(void *)buf)[i]);
			else
				putf("%u", (unsigned int)((uint16_t *)(void *)buf)[i]);
			break;
		case 4:
			if (is_signed)
				putf("%d", (int)((int32_t *)(void *)buf)[i]);
			else
				putf("%u", (unsigned int)((uint32_t *)(void *)buf)[i]);
			break;
		default:
			if (is_signed)
				putf("%jd", (intmax_t)((int64_t *)(void *)buf)[i]);
			else
				putf("%ju", (uintmax_t)((uint64_t *)(void *)buf)[i]);
		}
	}
	if (count > 1)
		put("]", 1);
	free(buf);
	return 0;
}

/*
 * One scalar value as JSON. Returns -1 when it cannot be read or has no JSON form (the caller decides
 * whether that is fatal or a skipped row). Opaque values are only handled for sysctl, never for trees.
 */
static int
emit_value(const int *mib, size_t miblen, unsigned int kind, const char *fmt, int tree)
{
	size_t len;

	switch (kind & CTLTYPE) {
	case CTLTYPE_INT:
	case CTLTYPE_S32:
		return emit_numbers(mib, miblen, 4, 1, tree);
	case CTLTYPE_UINT:
	case CTLTYPE_U32:
		return emit_numbers(mib, miblen, 4, 0, tree);
	case CTLTYPE_S8:
		return emit_numbers(mib, miblen, 1, 1, tree);
	case CTLTYPE_U8:
		return emit_numbers(mib, miblen, 1, 0, tree);
	case CTLTYPE_S16:
		return emit_numbers(mib, miblen, 2, 1, tree);
	case CTLTYPE_U16:
		return emit_numbers(mib, miblen, 2, 0, tree);
	case CTLTYPE_LONG:
	case CTLTYPE_S64:
		return emit_numbers(mib, miblen, 8, 1, tree);
	case CTLTYPE_ULONG:
	case CTLTYPE_U64:
		return emit_numbers(mib, miblen, 8, 0, tree);
	case CTLTYPE_STRING: {
		char v[1024];

		len = sizeof(v) - 1;
		if (sysctl(mib, (u_int)miblen, v, &len, NULL, 0) != 0)
			return -1;
		v[len < sizeof(v) ? len : sizeof(v) - 1] = '\0';
		jstr(v);
		return 0;
	}
	case CTLTYPE_OPAQUE:
		if (tree || fmt == NULL)
			return -1;
		if (strcmp(fmt, "S,timeval") == 0) {
			struct timeval tv;

			len = sizeof(tv);
			if (sysctl(mib, (u_int)miblen, &tv, &len, NULL, 0) != 0 || len != sizeof(tv))
				return -1;
			putf("{\"sec\":%jd,\"usec\":%jd}", (intmax_t)tv.tv_sec, (intmax_t)tv.tv_usec);
			return 0;
		}
		if (strcmp(fmt, "L") == 0 || strcmp(fmt, "LU") == 0) {
			long *values = malloc(MAX_ARRAY * sizeof(long));
			size_t n, j;

			if (values == NULL)
				fail();
			len = MAX_ARRAY * sizeof(long);
			if (sysctl(mib, (u_int)miblen, values, &len, NULL, 0) != 0 || len % sizeof(long) != 0) {
				free(values);
				return -1;
			}
			n = len / sizeof(long);
			put("[", 1);
			for (j = 0; j < n; j++) {
				if (j > 0)
					put(",", 1);
				if (fmt[1] == 'U')
					putf("%lu", (unsigned long)values[j]);
				else
					putf("%ld", values[j]);
			}
			put("]", 1);
			free(values);
			return 0;
		}
		return -1;
	default:
		return -1;
	}
}

/* Kind flags, and for opaque values the format string, of one oid. */
static int
oid_kind(const int *mib, size_t miblen, unsigned int *kind, char *fmt, size_t fmtsize)
{
	int qoid[CTL_MAXNAME + 2];
	size_t qlen;
	char meta[256];

	if (miblen == 0 || miblen > CTL_MAXNAME)
		return -1;
	qoid[0] = 0;
	qoid[1] = 4;
	memcpy(qoid + 2, mib, miblen * sizeof(int));
	qlen = sizeof(meta);
	if (sysctl(qoid, (u_int)miblen + 2, meta, &qlen, NULL, 0) != 0 || qlen < sizeof(*kind))
		return -1;
	memcpy(kind, meta, sizeof(*kind));
	fmt[0] = '\0';
	if (qlen > sizeof(*kind)) {
		size_t fmtlen = qlen - sizeof(*kind);

		if (memchr(meta + sizeof(*kind), '\0', fmtlen) == NULL)
			return -1;
		strlcpy(fmt, meta + sizeof(*kind), fmtsize);
	}
	return 0;
}

void
emit_sysctl(const char *name)
{
	int mib[CTL_MAXNAME + 2];
	size_t miblen = CTL_MAXNAME;
	unsigned int kind;
	char fmt[64];
	int first = 1;

	if (!name_allowed(name, 0) || sysctlnametomib(name, mib, &miblen) != 0 ||
	    oid_kind(mib, miblen, &kind, fmt, sizeof(fmt)) != 0)
		fail();
	put("{", 1);
	jkey("name", &first);
	jstr(name);
	jkey("value", &first);
	if (emit_value(mib, miblen, kind, fmt, 0) != 0)
		fail();
	put("}", 1);
}

#define TREE_MAX_ROWS	4096
#define TREE_MARGIN	(256U * 1024U)

/* One tree row; false when the oid is not a readable scalar (nothing is left in the output then). */
static int
tree_row(const int *oid, size_t oidlen, int *count)
{
	int qoid[CTL_MAXNAME + 2];
	char name[256], fmt[64];
	unsigned int kind;
	size_t nlen = sizeof(name) - 1, mark = output_used();

	if (oid_kind(oid, oidlen, &kind, fmt, sizeof(fmt)) != 0 || (kind & CTLFLAG_SKIP) || !(kind & CTLFLAG_RD))
		return 0;
	switch (kind & CTLTYPE) {
	case CTLTYPE_NODE:
	case CTLTYPE_OPAQUE:
		return 0;
	default:
		break;
	}
	qoid[0] = 0;
	qoid[1] = 1;
	memcpy(qoid + 2, oid, oidlen * sizeof(int));
	if (sysctl(qoid, (u_int)oidlen + 2, name, &nlen, NULL, 0) != 0 || nlen == 0)
		return 0;
	name[nlen] = '\0';
	if (denied_name(name))
		return 0;
	if (*count > 0)
		put(",", 1);
	put("{\"name\":", 8);
	jstr(name);
	put(",\"value\":", 9);
	if (emit_value(oid, oidlen, kind, fmt, 1) != 0) {
		output_truncate(mark);
		return 0;
	}
	put("}", 1);
	(*count)++;
	return 1;
}

void
emit_sysctl_tree(const char *prefix)
{
	int mib[CTL_MAXNAME + 2], cur[CTL_MAXNAME + 2], next[CTL_MAXNAME + 2], qoid[CTL_MAXNAME + 2];
	size_t miblen = CTL_MAXNAME, curlen, nextlen;
	int count = 0;

	if (!name_allowed(prefix, 1) || sysctlnametomib(prefix, mib, &miblen) != 0 || miblen == 0)
		fail();
	put("[", 1);
	tree_row(mib, miblen, &count);
	memcpy(cur, mib, miblen * sizeof(int));
	curlen = miblen;
	while (count < TREE_MAX_ROWS && output_used() < OUTPUT_LIMIT - TREE_MARGIN) {
		qoid[0] = 0;
		qoid[1] = 2;
		memcpy(qoid + 2, cur, curlen * sizeof(int));
		nextlen = sizeof(next);
		if (sysctl(qoid, (u_int)curlen + 2, next, &nextlen, NULL, 0) != 0 || nextlen % sizeof(int) != 0)
			break;
		nextlen /= sizeof(int);
		if (nextlen < miblen || memcmp(next, mib, miblen * sizeof(int)) != 0)
			break;
		tree_row(next, nextlen, &count);
		memcpy(cur, next, nextlen * sizeof(int));
		curlen = nextlen;
	}
	put("]", 1);
}

/* ---------- kernel environment ---------- */

static int
kenv_allowed(const char *name)
{
	static const char *const keys[] = {
		"efi-version", "console", "net.isr.maxthreads", "net.isr.bindthreads",
		"kern.ipc.nmbclusters", "hint.hwpstate_intel.0.disabled",
		"machdep.hwpstate_amd_cppc_enable", "machdep.hwpstate_pkg_ctrl",
		"vm.pmap.pti", "cpu_microcode_load", "cpu_microcode_name",
	};
	size_t i, len = strlen(name);

	if (len == 0 || len > NAME_LIMIT || !islower((unsigned char)name[0]))
		return 0;
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)name[i];
		if (!(islower(c) || isdigit(c) || c == '.' || c == '_' || c == '-'))
			return 0;
	}
	for (i = 0; i < nitems(keys); i++)
		if (strcmp(name, keys[i]) == 0)
			return 1;
	return strncmp(name, "smbios.", 7) == 0;
}

void
emit_kenv(const char *name)
{
	char value[KENV_MVALLEN + 1];
	int first = 1, n;

	if (!kenv_allowed(name))
		fail();
	n = kenv(KENV_GET, name, value, sizeof(value) - 1);
	if (n < 0)
		fail();
	value[n < (int)sizeof(value) ? n : (int)sizeof(value) - 1] = '\0';
	put("{", 1);
	jkey("name", &first);
	jstr(name);
	jkey("value", &first);
	jstr(value);
	put("}", 1);
}

