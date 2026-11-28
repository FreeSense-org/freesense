/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Packet filter limits, timeouts, per-interface counters and ALTQ queues from /dev/pf. Read-only ioctls only.
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <net/pfvar.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sysinfo.h"

#define MAX_IFACES	1024
#define MAX_QUEUES	4096

/* Hard limits (`pfctl -vsm`): DIOCGETLIMIT by index, named as pfctl names them. */
static const char *const limit_names[] = {
	"states", "src-nodes", "frags", "table-entries", "anchors", "eth-anchors",
};

void
emit_pf_limits(void)
{
	int fd = open_pf();
	unsigned int i;

	_Static_assert(nitems(limit_names) == PF_LIMIT_MAX, "limit name table");
	put("[", 1);
	for (i = 0; i < nitems(limit_names); i++) {
		struct pfioc_limit pl;
		int first = 1;

		memset(&pl, 0, sizeof(pl));
		pl.index = (int)i;
		if (ioctl(fd, DIOCGETLIMIT, &pl) != 0)
			fail();
		if (i > 0)
			put(",", 1);
		put("{", 1);
		jkey("name", &first);
		jstr(limit_names[i]);
		jkey("limit", &first);
		putf("%u", pl.limit);
		put("}", 1);
	}
	put("]", 1);
	close(fd);
}

/* Timeouts (`pfctl -vst`), in the order pfctl prints them. */
static const struct { const char *name; int index; } timeout_names[] = {
	{"tcp.first", PFTM_TCP_FIRST_PACKET}, {"tcp.opening", PFTM_TCP_OPENING},
	{"tcp.established", PFTM_TCP_ESTABLISHED}, {"tcp.closing", PFTM_TCP_CLOSING},
	{"tcp.finwait", PFTM_TCP_FIN_WAIT}, {"tcp.closed", PFTM_TCP_CLOSED}, {"tcp.tsdiff", PFTM_TS_DIFF},
	{"sctp.first", PFTM_SCTP_FIRST_PACKET}, {"sctp.opening", PFTM_SCTP_OPENING},
	{"sctp.established", PFTM_SCTP_ESTABLISHED}, {"sctp.closing", PFTM_SCTP_CLOSING},
	{"sctp.closed", PFTM_SCTP_CLOSED},
	{"udp.first", PFTM_UDP_FIRST_PACKET}, {"udp.single", PFTM_UDP_SINGLE}, {"udp.multiple", PFTM_UDP_MULTIPLE},
	{"icmp.first", PFTM_ICMP_FIRST_PACKET}, {"icmp.error", PFTM_ICMP_ERROR_REPLY},
	{"other.first", PFTM_OTHER_FIRST_PACKET}, {"other.single", PFTM_OTHER_SINGLE},
	{"other.multiple", PFTM_OTHER_MULTIPLE},
	{"frag", PFTM_FRAG}, {"interval", PFTM_INTERVAL},
	{"adaptive.start", PFTM_ADAPTIVE_START}, {"adaptive.end", PFTM_ADAPTIVE_END},
	{"src.track", PFTM_SRC_NODE},
};

void
emit_pf_timeouts(void)
{
	int fd = open_pf();
	size_t i;

	put("[", 1);
	for (i = 0; i < nitems(timeout_names); i++) {
		struct pfioc_tm tm;
		int first = 1, states = timeout_names[i].index == PFTM_ADAPTIVE_START ||
		    timeout_names[i].index == PFTM_ADAPTIVE_END;

		memset(&tm, 0, sizeof(tm));
		tm.timeout = timeout_names[i].index;
		if (ioctl(fd, DIOCGETTIMEOUT, &tm) != 0)
			fail();
		if (i > 0)
			put(",", 1);
		put("{", 1);
		jkey("name", &first);
		jstr(timeout_names[i].name);
		jkey("value", &first);
		putf("%d", tm.seconds);
		jkey("unit", &first);
		jstr(states ? "states" : "seconds");
		jkey("text", &first);
		putf("\"%d%s\"", tm.seconds, states ? " states" : "s");
		put("}", 1);
	}
	put("]", 1);
	close(fd);
}

/*
 * Interfaces (`pfctl -vvsI`). DIOCIGETIFACES fills an array of the kernel's copy of its interface record; the
 * installed headers only declare the kernel-side struct, so the wire layout is restated here. The kernel refuses
 * any other element size (ENODEV), and the layout was checked against `pfctl -vvsI` on 16-CURRENT.
 */
struct pf_wire_kif {
	char		name[IFNAMSIZ];
	unsigned char	tree[3 * sizeof(void *)];
	uint64_t	packets[2][2][2];	/* [family 4,6][in,out][pass,block] */
	uint64_t	bytes[2][2][2];
	uint32_t	tzero;
	uint32_t	flags;
	void		*unused[2];
	uint32_t	rulerefs;
	uint32_t	pad;
	void		*dynaddrs[2];
};

_Static_assert(sizeof(struct pf_wire_kif) == 216, "pf interface record size");
_Static_assert(offsetof(struct pf_wire_kif, tzero) == 168, "pf interface record layout");
_Static_assert(offsetof(struct pf_wire_kif, rulerefs) == 192, "pf interface record layout");

static int
iface_name_ok(const char *name)
{
	size_t i, len = strlen(name);

	if (len == 0 || len >= IFNAMSIZ || !(name[0] >= 'a' && name[0] <= 'z'))
		return 0;
	for (i = 1; i < len; i++) {
		unsigned char c = (unsigned char)name[i];

		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.'))
			return 0;
	}
	return 1;
}

void
emit_pf_interfaces(const char *filter)
{
	static const char *const direction[] = {"inpass", "inblock", "outpass", "outblock"};
	struct pfioc_iface io;
	struct pf_wire_kif *kifs;
	int fd, i;

	if (filter != NULL && !iface_name_ok(filter))
		fail();
	fd = open_pf();
	kifs = calloc(MAX_IFACES, sizeof(*kifs));
	if (kifs == NULL)
		fail();
	memset(&io, 0, sizeof(io));
	io.pfiio_buffer = kifs;
	io.pfiio_esize = (int)sizeof(*kifs);
	io.pfiio_size = MAX_IFACES;
	if (filter != NULL)
		strlcpy(io.pfiio_name, filter, sizeof(io.pfiio_name));
	if (ioctl(fd, DIOCIGETIFACES, &io) != 0 || io.pfiio_size < 0)
		fail();
	if (io.pfiio_size > MAX_IFACES)
		io.pfiio_size = MAX_IFACES;
	put("[", 1);
	for (i = 0; i < io.pfiio_size; i++) {
		const struct pf_wire_kif *k = &kifs[i];
		char name[IFNAMSIZ + 1];
		int first = 1, family, any = 0;

		snprintf(name, sizeof(name), "%.*s", IFNAMSIZ, k->name);
		if (i > 0)
			put(",", 1);
		put("{", 1);
		jkey("name", &first);
		jstr(name);
		jkey("flags", &first);
		put("[", 1);
		if (k->flags & PFI_IFLAG_REFS) {
			put("\"refs\"", 6);
			any = 1;
		}
		if (k->flags & PFI_IFLAG_SKIP) {
			put(any ? ",\"skip\"" : "\"skip\"", any ? 7 : 6);
			any = 1;
		}
		if (k->flags & PFI_IFLAG_ANY)
			put(any ? ",\"any\"" : "\"any\"", any ? 6 : 5);
		put("]", 1);
		jkey("cleared", &first);
		putf("%u", (unsigned int)k->tzero);
		jkey("references", &first);
		putf("%u", (unsigned int)k->rulerefs);
		jkey("stats", &first);
		put("{", 1);
		for (family = 0; family < 2; family++) {
			int d;

			if (family > 0)
				put(",", 1);
			put(family == 0 ? "\"4\":{" : "\"6\":{", 5);
			for (d = 0; d < 4; d++) {
				if (d > 0)
					put(",", 1);
				putf("\"%s\":{\"packets\":%ju,\"bytes\":%ju}", direction[d],
				    (uintmax_t)k->packets[family][d / 2][d % 2],
				    (uintmax_t)k->bytes[family][d / 2][d % 2]);
			}
			put("}", 1);
		}
		put("}", 1);
		put("}", 1);
	}
	put("]", 1);
	free(kifs);
	close(fd);
}

/* Queues (`pfctl -sq -v`): ALTQ. A kernel without ALTQ answers ENODEV and the list is empty. */
void
emit_pf_queues(void)
{
	static const char *const schedulers[] = {"none", "cbq", "wfq", "afmap", "fifoq", "red", "rio", "localq",
	    "hfsc", "cdnr", "blue", "priq", "fairq", "codel"};
	struct pfioc_altq_v1 *io;
	uint32_t count, i;
	int fd = open_pf();

	io = calloc(1, sizeof(*io));
	if (io == NULL)
		fail();
	io->version = PF_ALTQ_VERSION;
	if (ioctl(fd, DIOCGETALTQSV1, io) != 0) {
		if (errno != ENODEV && errno != EOPNOTSUPP && errno != ENOTTY)
			fail();
		put("[]", 2);
		goto done;
	}
	count = io->nr;
	if (count > MAX_QUEUES)
		count = MAX_QUEUES;
	put("[", 1);
	for (i = 0; i < count; i++) {
		const struct pf_altq_v1 *a;
		char text[PF_QNAME_SIZE + 1], ifname[IFNAMSIZ + 1];
		int first = 1;

		io->nr = i;
		if (ioctl(fd, DIOCGETALTQV1, io) != 0)
			fail();
		a = &io->altq;
		if (i > 0)
			put(",", 1);
		put("{", 1);
		snprintf(ifname, sizeof(ifname), "%.*s", IFNAMSIZ, a->ifname);
		jkey("interface", &first);
		jstr(ifname);
		snprintf(text, sizeof(text), "%.*s", PF_QNAME_SIZE, a->qname);
		jkey("name", &first);
		jstr(text);
		snprintf(text, sizeof(text), "%.*s", PF_QNAME_SIZE, a->parent);
		jkey("parent", &first);
		jstr(text);
		jkey("scheduler", &first);
		jstr(a->scheduler < nitems(schedulers) ? schedulers[a->scheduler] : "unknown");
		jkey("bandwidth", &first);
		putf("%ju", (uintmax_t)a->bandwidth);
		jkey("interface_bandwidth", &first);
		putf("%ju", (uintmax_t)a->ifbandwidth);
		jkey("priority", &first);
		putf("%u", (unsigned int)a->priority);
		jkey("qlimit", &first);
		putf("%u", (unsigned int)a->qlimit);
		jkey("flags", &first);
		putf("%u", (unsigned int)a->flags);
		jkey("qid", &first);
		putf("%u", (unsigned int)a->qid);
		put("}", 1);
	}
	put("]", 1);
done:
	free(io);
	close(fd);
}
