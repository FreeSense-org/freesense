/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Packet filter facts from /dev/pf: status, tables and table contents. Read-only ioctls only.
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/nv.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <net/if.h>
#include <net/pfvar.h>
#include <netinet/in.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sysinfo.h"

#define MAX_TABLES	4096
#define MAX_ADDRESSES	262144
#define NV_START	65536
#define NV_LIMIT	(4U * 1024U * 1024U)

int
open_pf(void)
{
	int fd = open("/dev/pf", O_RDONLY | O_CLOEXEC);

	if (fd < 0)
		fail();
	return fd;
}

static const char *const state_counter_names[] = {
	"match", "bad-offset", "fragment", "short", "normalize", "memory", "bad-timestamp", "congestion",
	"ip-option", "proto-cksum", "state-mismatch", "state-insert", "state-limit", "src-limit", "synproxy",
	"map-failed", "translate",
};
static const char *const limit_counter_names[] = {
	"max-states-per-rule", "max-src-states", "max-src-nodes", "max-src-conn", "max-src-conn-rate",
	"overload-table-insertion", "overload-flush-states", "synfloods-detected", "syncookies-sent",
	"syncookies-validated",
};
static const char *const table_counter_names[] = {"searches", "inserts", "removals"};

/* The nvlist holds {counters: number[], ids: number[]}; name the numbers in id order. */
static void
named_counters(const nvlist_t *status, const char *key, const char *const *names, size_t count)
{
	const nvlist_t *group;
	const uint64_t *values;
	size_t n, i;
	int first = 1;

	if (!nvlist_exists_nvlist(status, key))
		fail();
	group = nvlist_get_nvlist(status, key);
	if (!nvlist_exists_number_array(group, "counters"))
		fail();
	values = nvlist_get_number_array(group, "counters", &n);
	if (n != count)
		fail();
	put("{", 1);
	for (i = 0; i < n; i++) {
		jkey(names[i], &first);
		putf("%ju", (uintmax_t)values[i]);
	}
	put("}", 1);
}

static uint64_t
status_number(const nvlist_t *status, const char *key)
{
	return nvlist_exists_number(status, key) ? nvlist_get_number(status, key) : 0;
}

static void
status_json(const nvlist_t *status)
{
	const uint64_t *packets, *bytes;
	size_t np = 0, nb = 0;
	int first = 1, af, dir;

	put("{", 1);
	jkey("running", &first);
	put(nvlist_exists_bool(status, "running") && nvlist_get_bool(status, "running") ? "true" : "false",
	    nvlist_exists_bool(status, "running") && nvlist_get_bool(status, "running") ? 4 : 5);
	jkey("since", &first);
	putf("%ju", (uintmax_t)status_number(status, "since"));
	jkey("debug", &first);
	putf("%ju", (uintmax_t)status_number(status, "debug"));
	jkey("hostid", &first);
	putf("%ju", (uintmax_t)status_number(status, "hostid"));
	jkey("ifname", &first);
	jstr(nvlist_exists_string(status, "ifname") ? nvlist_get_string(status, "ifname") : "");
	jkey("states", &first);
	putf("%ju", (uintmax_t)status_number(status, "states"));
	jkey("source_nodes", &first);
	putf("%ju", (uintmax_t)status_number(status, "src_nodes"));
	jkey("halfopen_states", &first);
	putf("%ju", (uintmax_t)status_number(status, "halfopen_states"));
	jkey("syncookies_active", &first);
	put(nvlist_exists_bool(status, "syncookies_active") && nvlist_get_bool(status, "syncookies_active") ? "true" : "false",
	    nvlist_exists_bool(status, "syncookies_active") && nvlist_get_bool(status, "syncookies_active") ? 4 : 5);
	jkey("reassemble", &first);
	putf("%ju", (uintmax_t)status_number(status, "reass"));
	/* The ruleset checksum as `pfctl -v -s info` prints it: 0x and the 16 MD5 bytes as lowercase hex. */
	jkey("checksum", &first);
	{
		const unsigned char *sum;
		size_t sumlen = 0, i;

		if (!nvlist_exists_binary(status, "chksum"))
			fail();
		sum = nvlist_get_binary(status, "chksum", &sumlen);
		if (sum == NULL || sumlen != 16)
			fail();
		put("\"0x", 3);
		for (i = 0; i < sumlen; i++)
			putf("%02x", (unsigned int)sum[i]);
		put("\"", 1);
	}
	jkey("counters", &first);
	named_counters(status, "counters", state_counter_names, nitems(state_counter_names));
	jkey("limit_counters", &first);
	named_counters(status, "lcounters", limit_counter_names, nitems(limit_counter_names));
	jkey("state_table", &first);
	named_counters(status, "fcounters", table_counter_names, nitems(table_counter_names));
	jkey("source_table", &first);
	named_counters(status, "scounters", table_counter_names, nitems(table_counter_names));
	if (!nvlist_exists_number_array(status, "pcounters") || !nvlist_exists_number_array(status, "bcounters"))
		fail();
	packets = nvlist_get_number_array(status, "pcounters", &np);
	bytes = nvlist_get_number_array(status, "bcounters", &nb);
	if (np != 8 || nb != 4)
		fail();
	/* pcounters[family][direction][pass|block], bcounters[family][direction] */
	jkey("traffic", &first);
	put("{", 1);
	for (af = 0; af < 2; af++) {
		if (af > 0)
			put(",", 1);
		put(af == 0 ? "\"inet\":{" : "\"inet6\":{", af == 0 ? 8 : 9);
		for (dir = 0; dir < 2; dir++) {
			if (dir > 0)
				put(",", 1);
			put(dir == 0 ? "\"in\":" : "\"out\":", dir == 0 ? 5 : 6);
			putf("{\"pass_packets\":%ju,\"block_packets\":%ju,\"bytes\":%ju}",
			    (uintmax_t)packets[af * 4 + dir * 2], (uintmax_t)packets[af * 4 + dir * 2 + 1],
			    (uintmax_t)bytes[af * 2 + dir]);
		}
		put("}", 1);
	}
	put("}", 1);
	put("}", 1);
}

void
emit_pf_status(void)
{
	struct pfioc_nv nv;
	nvlist_t *list;
	int fd = open_pf();
	size_t size = NV_START;

	for (;;) {
		memset(&nv, 0, sizeof(nv));
		nv.data = malloc(size);
		if (nv.data == NULL)
			fail();
		nv.size = size;
		if (ioctl(fd, DIOCGETSTATUSNV, &nv) == 0)
			break;
		free(nv.data);
		if (errno != ENOSPC && errno != EFBIG && errno != ENOMEM)
			fail();
		size *= 2;
		if (size > NV_LIMIT)
			fail();
	}
	list = nvlist_unpack(nv.data, nv.len, 0);
	if (list == NULL)
		fail();
	status_json(list);
	nvlist_destroy(list);
	free(nv.data);
	close(fd);
}

static const struct { unsigned int bit; const char *name; } table_flags[] = {
	{PFR_TFLAG_PERSIST, "persist"}, {PFR_TFLAG_CONST, "const"}, {PFR_TFLAG_ACTIVE, "active"},
	{PFR_TFLAG_INACTIVE, "inactive"}, {PFR_TFLAG_REFERENCED, "referenced"}, {PFR_TFLAG_REFDANCHOR, "anchored"},
	{PFR_TFLAG_COUNTERS, "counters"},
};

static int
table_name_ok(const char *name)
{
	size_t i, len = strlen(name);

	if (len == 0 || len >= PF_TABLE_NAME_SIZE)
		return 0;
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)name[i];

		if (!(isalnum(c) || c == '_' || c == '.' || c == '-'))
			return 0;
	}
	return 1;
}

void
emit_pf_tables(void)
{
	struct pfioc_table io;
	struct pfr_tstats *stats;
	int fd = open_pf(), i, listed = 0;

	memset(&io, 0, sizeof(io));
	io.pfrio_esize = sizeof(struct pfr_tstats);
	if (ioctl(fd, DIOCRGETTSTATS, &io) != 0 || io.pfrio_size < 0)
		fail();
	if (io.pfrio_size > MAX_TABLES)
		io.pfrio_size = MAX_TABLES;
	stats = calloc((size_t)io.pfrio_size + 1, sizeof(*stats));
	if (stats == NULL)
		fail();
	io.pfrio_buffer = stats;
	io.pfrio_esize = sizeof(struct pfr_tstats);
	if (ioctl(fd, DIOCRGETTSTATS, &io) != 0)
		fail();
	if (io.pfrio_size > MAX_TABLES)
		io.pfrio_size = MAX_TABLES;
	put("[", 1);
	for (i = 0; i < io.pfrio_size; i++) {
		const struct pfr_table *t = &stats[i].pfrts_t;
		size_t f;
		int first = 1, any = 0;
		char name[PF_TABLE_NAME_SIZE + 1], anchor[MAXPATHLEN];

		/* pfctl -s Tables lists active tables only: pf's own interface (dynamic address) tables are inactive. */
		if (!(t->pfrt_flags & PFR_TFLAG_ACTIVE))
			continue;
		snprintf(name, sizeof(name), "%.*s", PF_TABLE_NAME_SIZE, t->pfrt_name);
		snprintf(anchor, sizeof(anchor), "%s", t->pfrt_anchor);
		if (listed++ > 0)
			put(",", 1);
		put("{", 1);
		jkey("name", &first);
		jstr(name);
		jkey("anchor", &first);
		jstr(anchor);
		jkey("flags", &first);
		put("[", 1);
		for (f = 0; f < nitems(table_flags); f++)
			if (t->pfrt_flags & table_flags[f].bit) {
				if (any)
					put(",", 1);
				any = 1;
				jstr(table_flags[f].name);
			}
		put("]", 1);
		jkey("addresses", &first);
		putf("%d", stats[i].pfrts_cnt);
		jkey("rules", &first);
		putf("%d", stats[i].pfrts_refcnt[PFR_REFCNT_RULE]);
		jkey("anchors", &first);
		putf("%d", stats[i].pfrts_refcnt[PFR_REFCNT_ANCHOR]);
		jkey("created", &first);
		putf("%jd", (intmax_t)stats[i].pfrts_tzero);
		jkey("matches", &first);
		putf("%ju", (uintmax_t)stats[i].pfrts_match);
		jkey("misses", &first);
		putf("%ju", (uintmax_t)stats[i].pfrts_nomatch);
		put("}", 1);
	}
	put("]", 1);
	free(stats);
	close(fd);
}

void
emit_pf_table(const char *name)
{
	struct pfioc_table io;
	struct pfr_addr *addrs;
	int fd, i, emitted = 0;

	if (!table_name_ok(name))
		fail();
	fd = open_pf();
	memset(&io, 0, sizeof(io));
	strlcpy(io.pfrio_table.pfrt_name, name, sizeof(io.pfrio_table.pfrt_name));
	io.pfrio_esize = sizeof(struct pfr_addr);
	if (ioctl(fd, DIOCRGETADDRS, &io) != 0 || io.pfrio_size < 0)
		fail();
	if (io.pfrio_size > MAX_ADDRESSES)
		io.pfrio_size = MAX_ADDRESSES;
	addrs = calloc((size_t)io.pfrio_size + 1, sizeof(*addrs));
	if (addrs == NULL)
		fail();
	io.pfrio_buffer = addrs;
	if (ioctl(fd, DIOCRGETADDRS, &io) != 0)
		fail();
	if (io.pfrio_size > MAX_ADDRESSES)
		io.pfrio_size = MAX_ADDRESSES;
	put("[", 1);
	for (i = 0; i < io.pfrio_size; i++) {
		char text[INET6_ADDRSTRLEN];
		int first = 1;

		if (addrs[i].pfra_af == AF_INET)
			inet_ntop(AF_INET, &addrs[i].pfra_ip4addr, text, sizeof(text));
		else if (addrs[i].pfra_af == AF_INET6)
			inet_ntop(AF_INET6, &addrs[i].pfra_ip6addr, text, sizeof(text));
		else
			continue;
		if (emitted++ > 0)
			put(",", 1);
		put("{", 1);
		jkey("address", &first);
		jstr(text);
		jkey("prefix", &first);
		putf("%d", (int)addrs[i].pfra_net);
		jkey("not", &first);
		put(addrs[i].pfra_not ? "true" : "false", addrs[i].pfra_not ? 4 : 5);
		put("}", 1);
	}
	put("]", 1);
	free(addrs);
	close(fd);
}
