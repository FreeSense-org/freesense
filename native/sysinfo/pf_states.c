/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 *
 * The pf state table through the pf generic netlink family (read-only dump).
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/socket.h>

#include <netinet/in.h>
#include <netlink/netlink.h>
#include <netlink/netlink_generic.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_generic.h>
#include <netpfil/pf/pf_nl.h>

#include <arpa/inet.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sysinfo.h"

#define STATES_DEFAULT	5000
#define STATES_MAX	50000
#define ROOM_RESERVE	(256U * 1024U)

struct pf_ip {
	uint8_t	len;
	uint8_t	bytes[16];
};

struct pf_key {
	struct pf_ip	addr0, addr1;
	uint16_t	port0, port1;
	uint8_t		af;
	uint16_t	proto;
};

struct pf_peer {
	uint8_t		state;
	uint16_t	flags;
};

struct pf_state {
	uint64_t	id;
	uint32_t	creatorid;
	char		*ifname;
	struct pf_key	wire, stack;
	struct pf_peer	src, dst;
	uint32_t	rule, creation, expire;
	uint64_t	packets0, packets1, bytes0, bytes1;
	uint8_t		af, proto, direction, timeout;
};

static bool
parse_ip(struct snl_state *ss __unused, struct nlattr *nla, const void *arg __unused, void *target)
{
	struct pf_ip *ip = target;
	uint32_t n = NLA_DATA_LEN(nla);

	if (n != 4 && n != 16)
		return (false);
	memcpy(ip->bytes, NLA_DATA(nla), n);
	ip->len = (uint8_t)n;
	return (true);
}

#define	_OUT(_field)	offsetof(struct pf_key, _field)
static const struct snl_attr_parser key_attrs[] = {
	{ .type = PF_STK_ADDR0, .off = _OUT(addr0), .cb = parse_ip },
	{ .type = PF_STK_ADDR1, .off = _OUT(addr1), .cb = parse_ip },
	{ .type = PF_STK_PORT0, .off = _OUT(port0), .cb = snl_attr_get_uint16 },
	{ .type = PF_STK_PORT1, .off = _OUT(port1), .cb = snl_attr_get_uint16 },
	{ .type = PF_STK_AF, .off = _OUT(af), .cb = snl_attr_get_uint8 },
	{ .type = PF_STK_PROTO, .off = _OUT(proto), .cb = snl_attr_get_uint16 },
};
SNL_DECLARE_ATTR_PARSER(key_parser, key_attrs);
#undef _OUT

#define	_OUT(_field)	offsetof(struct pf_peer, _field)
static const struct snl_attr_parser peer_attrs[] = {
	{ .type = PF_STP_STATE, .off = _OUT(state), .cb = snl_attr_get_uint8 },
	{ .type = PF_STP_PFSS_FLAGS, .off = _OUT(flags), .cb = snl_attr_get_uint16 },
};
SNL_DECLARE_ATTR_PARSER(peer_parser, peer_attrs);
#undef _OUT

#define	_OUT(_field)	offsetof(struct pf_state, _field)
static const struct snl_attr_parser state_attrs[] = {
	{ .type = PF_ST_ID, .off = _OUT(id), .cb = snl_attr_get_uint64 },
	{ .type = PF_ST_CREATORID, .off = _OUT(creatorid), .cb = snl_attr_get_uint32 },
	{ .type = PF_ST_IFNAME, .off = _OUT(ifname), .cb = snl_attr_get_string },
	{ .type = PF_ST_KEY_WIRE, .off = _OUT(wire), .arg = &key_parser, .cb = snl_attr_get_nested },
	{ .type = PF_ST_KEY_STACK, .off = _OUT(stack), .arg = &key_parser, .cb = snl_attr_get_nested },
	{ .type = PF_ST_PEER_SRC, .off = _OUT(src), .arg = &peer_parser, .cb = snl_attr_get_nested },
	{ .type = PF_ST_PEER_DST, .off = _OUT(dst), .arg = &peer_parser, .cb = snl_attr_get_nested },
	{ .type = PF_ST_RULE, .off = _OUT(rule), .cb = snl_attr_get_uint32 },
	{ .type = PF_ST_CREATION, .off = _OUT(creation), .cb = snl_attr_get_uint32 },
	{ .type = PF_ST_EXPIRE, .off = _OUT(expire), .cb = snl_attr_get_uint32 },
	{ .type = PF_ST_PACKETS0, .off = _OUT(packets0), .cb = snl_attr_get_uint64 },
	{ .type = PF_ST_PACKETS1, .off = _OUT(packets1), .cb = snl_attr_get_uint64 },
	{ .type = PF_ST_BYTES0, .off = _OUT(bytes0), .cb = snl_attr_get_uint64 },
	{ .type = PF_ST_BYTES1, .off = _OUT(bytes1), .cb = snl_attr_get_uint64 },
	{ .type = PF_ST_AF, .off = _OUT(af), .cb = snl_attr_get_uint8 },
	{ .type = PF_ST_PROTO, .off = _OUT(proto), .cb = snl_attr_get_uint8 },
	{ .type = PF_ST_DIRECTION, .off = _OUT(direction), .cb = snl_attr_get_uint8 },
	{ .type = PF_ST_TIMEOUT, .off = _OUT(timeout), .cb = snl_attr_get_uint8 },
};
#undef _OUT
SNL_DECLARE_GENL_PARSER(state_parser, state_attrs);

static void
emit_ip(const struct pf_ip *ip, int af)
{
	char text[INET6_ADDRSTRLEN];

	text[0] = '\0';
	if (ip->len == 16 && af == AF_INET6)
		inet_ntop(AF_INET6, ip->bytes, text, sizeof(text));
	else if (ip->len >= 4 && af == AF_INET)
		inet_ntop(AF_INET, ip->bytes, text, sizeof(text));
	jstr(text);
}

static void
emit_key(const struct pf_key *key, int af)
{
	int first = 1;

	put("{", 1);
	jkey("address0", &first);
	emit_ip(&key->addr0, af);
	jkey("port0", &first);
	putf("%u", (unsigned int)ntohs(key->port0));
	jkey("address1", &first);
	emit_ip(&key->addr1, af);
	jkey("port1", &first);
	putf("%u", (unsigned int)ntohs(key->port1));
	put("}", 1);
}

void
emit_pf_states(const char *limit_text)
{
	struct snl_state ss;
	struct snl_writer nw;
	struct nlmsghdr *hdr;
	struct snl_errmsg_data e = {};
	uint16_t family;
	uint32_t seq;
	unsigned long limit = STATES_DEFAULT, total = 0, emitted = 0;
	int truncated = 0;

	if (limit_text != NULL) {
		char *end;

		limit = strtoul(limit_text, &end, 10);
		if (*limit_text == '\0' || *end != '\0' || limit == 0 || limit > STATES_MAX)
			fail();
	}
	if (!snl_init(&ss, NETLINK_GENERIC))
		fail();
	family = snl_get_genl_family(&ss, PFNL_FAMILY_NAME);
	if (family == 0)
		fail();
	snl_init_writer(&ss, &nw);
	hdr = snl_create_genl_msg_request(&nw, family, PFNL_CMD_GETSTATES);
	if (hdr == NULL || (hdr = snl_finalize_msg(&nw)) == NULL)
		fail();
	seq = hdr->nlmsg_seq;
	if (!snl_send_message(&ss, hdr))
		fail();
	put("{\"states\":[", 11);
	while ((hdr = snl_read_reply_multi(&ss, seq, &e)) != NULL) {
		struct pf_state st;
		int first = 1;

		memset(&st, 0, sizeof(st));
		if (!snl_parse_nlmsg(&ss, hdr, &state_parser, &st)) {
			snl_clear_lb(&ss);
			continue;
		}
		total++;
		if (emitted >= limit || output_used() + ROOM_RESERVE > OUTPUT_LIMIT) {
			truncated = 1;
			snl_clear_lb(&ss);
			continue;
		}
		if (emitted++ > 0)
			put(",", 1);
		put("{", 1);
		jkey("id", &first);
		putf("%ju", (uintmax_t)st.id);
		jkey("creator", &first);
		putf("%u", (unsigned int)st.creatorid);
		jkey("interface", &first);
		jstr(st.ifname != NULL ? st.ifname : "");
		jkey("family", &first);
		jstr(st.wire.af == AF_INET6 ? "inet6" : "inet");
		jkey("protocol", &first);
		putf("%u", (unsigned int)st.wire.proto);
		jkey("direction", &first);
		jstr(st.direction == 1 ? "in" : "out");
		jkey("wire", &first);
		emit_key(&st.wire, st.wire.af);
		jkey("stack", &first);
		emit_key(&st.stack, st.stack.af);
		jkey("source_state", &first);
		putf("%u", (unsigned int)st.src.state);
		jkey("destination_state", &first);
		putf("%u", (unsigned int)st.dst.state);
		jkey("rule", &first);
		putf("%u", (unsigned int)st.rule);
		jkey("age", &first);
		putf("%u", (unsigned int)st.creation);
		jkey("expires", &first);
		putf("%u", (unsigned int)st.expire);
		jkey("packets", &first);
		putf("[%ju,%ju]", (uintmax_t)st.packets0, (uintmax_t)st.packets1);
		jkey("bytes", &first);
		putf("[%ju,%ju]", (uintmax_t)st.bytes0, (uintmax_t)st.bytes1);
		put("}", 1);
		snl_clear_lb(&ss);
	}
	if (e.error != 0)
		fail();
	put("],", 2);
	putf("\"total\":%lu,\"truncated\":%s}", total, truncated ? "true" : "false");
	snl_free(&ss);
}
