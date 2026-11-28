/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Anchors below the main ruleset and the Ethernet (layer 2) rules of the main anchor from /dev/pf. Read-only ioctls
 * only (DIOCGETRULESETS/DIOCGETRULESET, DIOCGETETHRULESETS/DIOCGETETHRULESET, DIOCGETETHRULES/DIOCGETETHRULE without
 * counter clearing).
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/nv.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/pfvar.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sysinfo.h"

#define NV_START	65536
#define NV_LIMIT	(4U * 1024U * 1024U)
#define MAX_ANCHORS	4096
#define MAX_ETH_RULES	20000
#define MAX_ETH_LABELS	8

/* One nv ioctl: the request is packed from `in` (consumed), the reply buffer doubles up to the cap. */
static nvlist_t *
nv_call(int fd, unsigned long cmd, nvlist_t *in)
{
	struct pfioc_nv nv;
	nvlist_t *out;
	size_t size = NV_START, len = 0;
	void *packed;

	if (in == NULL || nvlist_error(in) != 0)
		fail();
	packed = nvlist_pack(in, &len);
	nvlist_destroy(in);
	if (packed == NULL || len > NV_START)
		fail();
	for (;;) {
		memset(&nv, 0, sizeof(nv));
		nv.data = malloc(size);
		if (nv.data == NULL)
			fail();
		memcpy(nv.data, packed, len);
		nv.len = len;
		nv.size = size;
		if (ioctl(fd, cmd, &nv) == 0)
			break;
		free(nv.data);
		if (errno != ENOSPC && errno != EFBIG && errno != ENOMEM)
			fail();
		size *= 2;
		if (size > NV_LIMIT)
			fail();
	}
	free(packed);
	out = nvlist_unpack(nv.data, nv.len, 0);
	free(nv.data);
	if (out == NULL)
		fail();
	return out;
}

static uint64_t
number(const nvlist_t *l, const char *key)
{
	return nvlist_exists_number(l, key) ? nvlist_get_number(l, key) : 0;
}

static int
flag(const nvlist_t *l, const char *key)
{
	return nvlist_exists_bool(l, key) && nvlist_get_bool(l, key);
}

static const char *
text(const nvlist_t *l, const char *key)
{
	return nvlist_exists_string(l, key) ? nvlist_get_string(l, key) : "";
}

/*
 * `pfctl -s Anchors`: the anchors of the main ruleset, filter anchors first, then Ethernet anchors, each by its
 * name below the main ruleset (a nested anchor is "outer/inner").
 */
void
emit_pf_anchors(void)
{
	struct pfioc_ruleset rs;
	nvlist_t *out, *in;
	uint64_t eth, i;
	unsigned int count, n, emitted = 0;
	int fd = open_pf();

	memset(&rs, 0, sizeof(rs));
	if (ioctl(fd, DIOCGETRULESETS, &rs) != 0)
		fail();
	count = rs.nr;
	if (count > MAX_ANCHORS)
		fail();
	put("[", 1);
	for (n = 0; n < count; n++) {
		char name[PF_ANCHOR_NAME_SIZE + 1];

		memset(&rs, 0, sizeof(rs));
		rs.nr = n;
		if (ioctl(fd, DIOCGETRULESET, &rs) != 0)
			fail();
		snprintf(name, sizeof(name), "%.*s", PF_ANCHOR_NAME_SIZE, rs.name);
		/* pfctl creates this reserved ruleset itself when it loads rules and never lists it. */
		if (strcmp(name, PF_RESERVED_ANCHOR) == 0)
			continue;
		if (emitted++ > 0)
			put(",", 1);
		jstr(name);
	}
	in = nvlist_create(0);
	nvlist_add_string(in, "path", "");
	out = nv_call(fd, DIOCGETETHRULESETS, in);
	eth = number(out, "nr");
	nvlist_destroy(out);
	if (eth > MAX_ANCHORS || emitted + eth > MAX_ANCHORS)
		fail();
	for (i = 0; i < eth; i++) {
		in = nvlist_create(0);
		nvlist_add_string(in, "path", "");
		nvlist_add_number(in, "nr", i);
		out = nv_call(fd, DIOCGETETHRULESET, in);
		if (strcmp(text(out, "name"), PF_RESERVED_ANCHOR) == 0) {
			nvlist_destroy(out);
			continue;
		}
		if (emitted++ > 0)
			put(",", 1);
		jstr(text(out, "name"));
		nvlist_destroy(out);
	}
	put("]", 1);
	close(fd);
}

static const char *
eth_action(uint64_t action)
{
	switch (action) {
	case PF_PASS:
		return "pass";
	case PF_DROP:
		return "block";
	case PF_MATCH:
		return "match";
	default:
		return "unknown";
	}
}

/*
 * `pfctl -v -s ethernet`: the Ethernet rules of the main anchor in evaluation order. An anchor call is a row with
 * action "anchor" and the anchor name; `protocol` is the Ethernet type (0 for any).
 */
void
emit_pf_ethernet(void)
{
	nvlist_t *out, *in;
	uint64_t count, ticket, i;
	int fd = open_pf();

	in = nvlist_create(0);
	nvlist_add_string(in, "anchor", "");
	out = nv_call(fd, DIOCGETETHRULES, in);
	count = number(out, "nr");
	ticket = number(out, "ticket");
	nvlist_destroy(out);
	if (count > MAX_ETH_RULES)
		fail();
	put("[", 1);
	for (i = 0; i < count; i++) {
		static const char *const direction[] = {"any", "in", "out"};
		const char *anchor;
		const char *const *labels;
		size_t nlabels = 0, l, shown = 0;
		uint64_t dir;
		int first = 1;

		in = nvlist_create(0);
		nvlist_add_string(in, "anchor", "");
		nvlist_add_number(in, "ticket", ticket);
		nvlist_add_number(in, "nr", i);
		nvlist_add_bool(in, "clear", false);
		out = nv_call(fd, DIOCGETETHRULE, in);
		anchor = text(out, "anchor_call");
		dir = number(out, "direction");
		if (i > 0)
			put(",", 1);
		put("{", 1);
		jkey("number", &first);
		putf("%ju", (uintmax_t)number(out, "nr"));
		jkey("action", &first);
		jstr(anchor[0] != '\0' ? "anchor" : eth_action(number(out, "action")));
		jkey("direction", &first);
		jstr(dir < nitems(direction) ? direction[dir] : "any");
		jkey("quick", &first);
		put(flag(out, "quick") ? "true" : "false", flag(out, "quick") ? 4 : 5);
		jkey("interface", &first);
		jstr(text(out, "ifname"));
		jkey("interface_not", &first);
		put(flag(out, "ifnot") ? "true" : "false", flag(out, "ifnot") ? 4 : 5);
		jkey("protocol", &first);
		putf("%ju", (uintmax_t)number(out, "proto"));
		labels = nvlist_exists_string_array(out, "labels") ?
		    nvlist_get_string_array(out, "labels", &nlabels) : NULL;
		if (nlabels > MAX_ETH_LABELS)
			nlabels = MAX_ETH_LABELS;
		/* The kernel pads the array with empty strings: only set labels are rows. */
		jkey("label", &first);
		jstr(nlabels > 0 ? labels[0] : "");
		jkey("labels", &first);
		put("[", 1);
		for (l = 0; l < nlabels; l++) {
			if (labels[l][0] == '\0')
				continue;
			if (shown++ > 0)
				put(",", 1);
			jstr(labels[l]);
		}
		put("]", 1);
		jkey("anchor", &first);
		jstr(anchor);
		jkey("evaluations", &first);
		putf("%ju", (uintmax_t)number(out, "evaluations"));
		jkey("packets", &first);
		putf("%ju", (uintmax_t)(number(out, "packets-in") + number(out, "packets-out")));
		jkey("bytes", &first);
		putf("%ju", (uintmax_t)(number(out, "bytes-in") + number(out, "bytes-out")));
		put("}", 1);
		nvlist_destroy(out);
	}
	put("]", 1);
	close(fd);
}
