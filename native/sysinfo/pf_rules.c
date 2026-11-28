/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 *
 * The packet filter rules of the main ruleset, their labels and the source tracking nodes through the pf generic
 * netlink family (read-only: GETRULES, GETRULE without counter clearing, GET_SRCNODES).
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
#include <netinet/tcp.h>
#include <netlink/netlink.h>
#include <netlink/netlink_generic.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_generic.h>
#include <netpfil/pf/pf_nl.h>

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sysinfo.h"

#define MAX_RULES	20000
#define MAX_NODES	50000
#define MAX_LABELS	5

struct pf_addr_w {
	uint8_t		type;
	uint8_t		iflags;
	uint8_t		addr[16];
	uint8_t		mask[16];
	char		*ifname;
	char		*tablename;
	uint32_t	tblcnt;
	uint32_t	dyncnt;
};

struct pf_raddr {
	struct pf_addr_w	addr;
	uint16_t		port0, port1;
	uint8_t			neg, op;
};

struct pf_labels {
	char	*label[MAX_LABELS];
	int	count;
};

struct pf_rule_w {
	struct pf_raddr	src, dst;
	struct pf_labels labels;
	char		*ifname, *rcv_ifname, *qname, *tagname, *anchor_call;
	uint32_t	nr, rule_flag, max_states, max_src_nodes, max_src_states, max_src_conn,
			max_src_conn_rate_limit, max_src_conn_rate_secs, rtableid, prob;
	uint16_t	max_mss, scrub_flags;
	uint8_t		action, direction, log, quick, if_not, natpass, keep_state, af, proto, type, code,
			flags, flagset, min_ttl, rcv_ifnot;
	uint64_t	packets_in, packets_out, bytes_in, bytes_out, evaluations, states_cur, states_total;
};

struct pf_getrules_w {
	uint32_t	nr, ticket;
};

static bool
parse_bytes16(struct snl_state *ss __unused, struct nlattr *nla, const void *arg __unused, void *target)
{
	uint32_t n = NLA_DATA_LEN(nla);

	if (n != 16 && n != 4)
		return (false);
	memcpy(target, NLA_DATA(nla), n);
	return (true);
}

#define	_OUT(_field)	offsetof(struct pf_addr_w, _field)
static const struct snl_attr_parser addr_attrs[] = {
	{ .type = PF_AT_ADDR, .off = _OUT(addr), .cb = parse_bytes16 },
	{ .type = PF_AT_MASK, .off = _OUT(mask), .cb = parse_bytes16 },
	{ .type = PF_AT_IFNAME, .off = _OUT(ifname), .cb = snl_attr_get_string },
	{ .type = PF_AT_TABLENAME, .off = _OUT(tablename), .cb = snl_attr_get_string },
	{ .type = PF_AT_TYPE, .off = _OUT(type), .cb = snl_attr_get_uint8 },
	{ .type = PF_AT_IFLAGS, .off = _OUT(iflags), .cb = snl_attr_get_uint8 },
	{ .type = PF_AT_TBLCNT, .off = _OUT(tblcnt), .cb = snl_attr_get_uint32 },
	{ .type = PF_AT_DYNCNT, .off = _OUT(dyncnt), .cb = snl_attr_get_uint32 },
};
SNL_DECLARE_ATTR_PARSER(addr_parser, addr_attrs);
#undef _OUT

#define	_OUT(_field)	offsetof(struct pf_raddr, _field)
static const struct snl_attr_parser raddr_attrs[] = {
	{ .type = PF_RAT_ADDR, .off = _OUT(addr), .arg = &addr_parser, .cb = snl_attr_get_nested },
	{ .type = PF_RAT_SRC_PORT, .off = _OUT(port0), .cb = snl_attr_get_uint16 },
	{ .type = PF_RAT_DST_PORT, .off = _OUT(port1), .cb = snl_attr_get_uint16 },
	{ .type = PF_RAT_NEG, .off = _OUT(neg), .cb = snl_attr_get_uint8 },
	{ .type = PF_RAT_OP, .off = _OUT(op), .cb = snl_attr_get_uint8 },
};
SNL_DECLARE_ATTR_PARSER(raddr_parser, raddr_attrs);
#undef _OUT

static bool
parse_labels(struct snl_state *ss __unused, struct nlattr *nla, const void *arg __unused, void *target)
{
	struct pf_labels *labels = target;
	uint32_t left = NLA_DATA_LEN(nla);
	struct nlattr *a = NLA_DATA(nla);

	while (left >= sizeof(struct nlattr)) {
		uint32_t len = a->nla_len, step = NLA_ALIGN(len);

		if (len < sizeof(struct nlattr) || step > left)
			break;
		if ((a->nla_type & NLA_TYPE_MASK) == PF_LT_LABEL && len > sizeof(struct nlattr) &&
		    labels->count < MAX_LABELS && ((char *)NLA_DATA(a))[NLA_DATA_LEN(a) - 1] == '\0')
			labels->label[labels->count++] = (char *)NLA_DATA(a);
		left -= step;
		a = (struct nlattr *)(void *)((char *)a + step);
	}
	return (true);
}

#define	_OUT(_field)	offsetof(struct pf_rule_w, _field)
static const struct snl_attr_parser rule_attrs[] = {
	{ .type = PF_RT_SRC, .off = _OUT(src), .arg = &raddr_parser, .cb = snl_attr_get_nested },
	{ .type = PF_RT_DST, .off = _OUT(dst), .arg = &raddr_parser, .cb = snl_attr_get_nested },
	{ .type = PF_RT_LABELS, .off = _OUT(labels), .cb = parse_labels },
	{ .type = PF_RT_IFNAME, .off = _OUT(ifname), .cb = snl_attr_get_string },
	{ .type = PF_RT_QNAME, .off = _OUT(qname), .cb = snl_attr_get_string },
	{ .type = PF_RT_TAGNAME, .off = _OUT(tagname), .cb = snl_attr_get_string },
	{ .type = PF_RT_RTABLEID, .off = _OUT(rtableid), .cb = snl_attr_get_uint32 },
	{ .type = PF_RT_MAX_STATES, .off = _OUT(max_states), .cb = snl_attr_get_uint32 },
	{ .type = PF_RT_MAX_SRC_NODES, .off = _OUT(max_src_nodes), .cb = snl_attr_get_uint32 },
	{ .type = PF_RT_MAX_SRC_STATES, .off = _OUT(max_src_states), .cb = snl_attr_get_uint32 },
	{ .type = PF_RT_MAX_SRC_CONN_RATE_LIMIT, .off = _OUT(max_src_conn_rate_limit), .cb = snl_attr_get_uint32 },
	{ .type = PF_RT_MAX_SRC_CONN_RATE_SECS, .off = _OUT(max_src_conn_rate_secs), .cb = snl_attr_get_uint32 },
	{ .type = PF_RT_NR, .off = _OUT(nr), .cb = snl_attr_get_uint32 },
	{ .type = PF_RT_PROB, .off = _OUT(prob), .cb = snl_attr_get_uint32 },
	{ .type = PF_RT_MAX_MSS, .off = _OUT(max_mss), .cb = snl_attr_get_uint16 },
	{ .type = PF_RT_SCRUB_FLAGS, .off = _OUT(scrub_flags), .cb = snl_attr_get_uint16 },
	{ .type = PF_RT_RULE_FLAG, .off = _OUT(rule_flag), .cb = snl_attr_get_uint32 },
	{ .type = PF_RT_ACTION, .off = _OUT(action), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_DIRECTION, .off = _OUT(direction), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_LOG, .off = _OUT(log), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_QUICK, .off = _OUT(quick), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_IF_NOT, .off = _OUT(if_not), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_NATPASS, .off = _OUT(natpass), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_KEEP_STATE, .off = _OUT(keep_state), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_AF, .off = _OUT(af), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_PROTO, .off = _OUT(proto), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_TYPE, .off = _OUT(type), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_CODE, .off = _OUT(code), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_FLAGS, .off = _OUT(flags), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_FLAGSET, .off = _OUT(flagset), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_MIN_TTL, .off = _OUT(min_ttl), .cb = snl_attr_get_uint8 },
	{ .type = PF_RT_PACKETS_IN, .off = _OUT(packets_in), .cb = snl_attr_get_uint64 },
	{ .type = PF_RT_PACKETS_OUT, .off = _OUT(packets_out), .cb = snl_attr_get_uint64 },
	{ .type = PF_RT_BYTES_IN, .off = _OUT(bytes_in), .cb = snl_attr_get_uint64 },
	{ .type = PF_RT_BYTES_OUT, .off = _OUT(bytes_out), .cb = snl_attr_get_uint64 },
	{ .type = PF_RT_EVALUATIONS, .off = _OUT(evaluations), .cb = snl_attr_get_uint64 },
	{ .type = PF_RT_STATES_CUR, .off = _OUT(states_cur), .cb = snl_attr_get_uint64 },
	{ .type = PF_RT_STATES_TOTAL, .off = _OUT(states_total), .cb = snl_attr_get_uint64 },
	{ .type = PF_RT_ANCHOR_CALL, .off = _OUT(anchor_call), .cb = snl_attr_get_string },
	{ .type = PF_RT_RCV_IFNAME, .off = _OUT(rcv_ifname), .cb = snl_attr_get_string },
	{ .type = PF_RT_MAX_SRC_CONN, .off = _OUT(max_src_conn), .cb = snl_attr_get_uint32 },
	{ .type = PF_RT_RCV_IFNOT, .off = _OUT(rcv_ifnot), .cb = snl_attr_get_bool },
};
#undef _OUT

SNL_DECLARE_GENL_PARSER(getrule_parser, rule_attrs);

#define	_OUT(_field)	offsetof(struct pf_getrules_w, _field)
static const struct snl_attr_parser getrules_attrs[] = {
	{ .type = PF_GR_NR, .off = _OUT(nr), .cb = snl_attr_get_uint32 },
	{ .type = PF_GR_TICKET, .off = _OUT(ticket), .cb = snl_attr_get_uint32 },
};
#undef _OUT
SNL_DECLARE_GENL_PARSER(getrules_parser, getrules_attrs);

static void
nl_open(struct snl_state *ss, uint16_t *family)
{
	if (!snl_init(ss, NETLINK_GENERIC))
		fail();
	*family = snl_get_genl_family(ss, PFNL_FAMILY_NAME);
	if (*family == 0)
		fail();
}

/* One request, one reply message; the parsed attribute pointers stay valid until snl_clear_lb(). */
static void
nl_call(struct snl_state *ss, struct snl_writer *nw, const struct snl_hdr_parser *parser, void *out)
{
	struct nlmsghdr *hdr = snl_finalize_msg(nw);
	uint32_t seq;

	if (hdr == NULL)
		fail();
	seq = hdr->nlmsg_seq;
	if (!snl_send_message(ss, hdr))
		fail();
	hdr = snl_read_reply(ss, seq);
	if (hdr == NULL || hdr->nlmsg_type == NLMSG_ERROR)
		fail();
	if (!snl_parse_nlmsg(ss, hdr, parser, out))
		fail();
}

/* ---- rule text, as `pfctl -vsr` prints a rule ---- */

static const char *
proto_name(uint8_t proto, char *buf, size_t size)
{
	struct protoent *p = getprotobynumber(proto);

	if (p != NULL && p->p_name != NULL)
		snprintf(buf, size, "%.31s", p->p_name);
	else
		snprintf(buf, size, "%u", (unsigned int)proto);
	return (buf);
}

static int
prefix_len(const uint8_t *mask, int bytes)
{
	int i, bits = 0;

	for (i = 0; i < bytes; i++) {
		uint8_t b = mask[i];

		if (b == 0xff) {
			bits += 8;
			continue;
		}
		while (b & 0x80) {
			bits++;
			b = (uint8_t)(b << 1);
		}
		break;
	}
	return (bits);
}

static bool
all_zero(const uint8_t *p, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (p[i] != 0)
			return (false);
	return (true);
}

static int
addr_family(const struct pf_rule_w *r, const struct pf_addr_w *a)
{
	if (r->af == AF_INET || r->af == AF_INET6)
		return (r->af);
	return (all_zero(a->addr + 4, 12) && all_zero(a->mask + 4, 12) ? AF_INET : AF_INET6);
}

/* The address as pfctl prints it, without a leading "! ". */
static void
addr_text(const struct pf_rule_w *r, const struct pf_addr_w *a, char *out, size_t size)
{
	char buf[INET6_ADDRSTRLEN], buf2[INET6_ADDRSTRLEN];
	int af = addr_family(r, a), bytes = af == AF_INET ? 4 : 16, bits;

	switch (a->type) {
	case PF_ADDR_DYNIFTL:
		snprintf(out, size, "(%.15s)", a->ifname != NULL ? a->ifname : "");
		return;
	case PF_ADDR_TABLE:
		snprintf(out, size, "<%.31s>", a->tablename != NULL ? a->tablename : "");
		return;
	case PF_ADDR_NOROUTE:
		snprintf(out, size, "no-route");
		return;
	case PF_ADDR_URPFFAILED:
		snprintf(out, size, "urpf-failed");
		return;
	case PF_ADDR_RANGE:
		if (inet_ntop(af, a->addr, buf, sizeof(buf)) == NULL || inet_ntop(af, a->mask, buf2, sizeof(buf2)) == NULL)
			buf[0] = buf2[0] = '\0';
		snprintf(out, size, "%s - %s", buf, buf2);
		return;
	default:
		break;
	}
	if (all_zero(a->addr, (size_t)bytes) && all_zero(a->mask, (size_t)bytes)) {
		snprintf(out, size, "any");
		return;
	}
	if (inet_ntop(af, a->addr, buf, sizeof(buf)) == NULL)
		buf[0] = '\0';
	bits = prefix_len(a->mask, bytes);
	if (bits == bytes * 8)
		snprintf(out, size, "%s", buf);
	else
		snprintf(out, size, "%s/%d", buf, bits);
}

static void
port_text(const struct pf_raddr *a, uint8_t proto, char *out, size_t size)
{
	static const char *const ops[] = {"", "><", "=", "!=", "<", "<=", ">", ">=", "<>", ":"};
	char first[32], second[32], pname[32];
	uint16_t p0 = ntohs(a->port0), p1 = ntohs(a->port1);
	struct servent *se;
	const char *proto_str = NULL;
	struct protoent *pe;

	out[0] = '\0';
	if (a->op == PF_OP_NONE || a->op > PF_OP_RRG)
		return;
	pe = getprotobynumber(proto);
	if (pe != NULL && (proto == IPPROTO_TCP || proto == IPPROTO_UDP))
		proto_str = pe->p_name;
	se = getservbyport(a->port0, proto_str);
	if (se != NULL && se->s_name != NULL && strlen(se->s_name) < sizeof(pname)) {
		snprintf(pname, sizeof(pname), "%s", se->s_name);
		snprintf(first, sizeof(first), "%s", pname);
	} else
		snprintf(first, sizeof(first), "%u", (unsigned int)p0);
	if (a->op == PF_OP_IRG || a->op == PF_OP_XRG || a->op == PF_OP_RRG) {
		se = getservbyport(a->port1, proto_str);
		if (se != NULL && se->s_name != NULL && strlen(se->s_name) < sizeof(pname))
			snprintf(second, sizeof(second), "%s", se->s_name);
		else
			snprintf(second, sizeof(second), "%u", (unsigned int)p1);
		if (a->op == PF_OP_RRG)
			snprintf(out, size, "%s:%s", first, second);
		else
			snprintf(out, size, "%s %s %s", first, ops[a->op], second);
		return;
	}
	snprintf(out, size, "%s %s", ops[a->op], first);
}

static size_t
append(char *buf, size_t size, size_t used, const char *fmt, ...) __printflike(4, 5);

static size_t
append(char *buf, size_t size, size_t used, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (used >= size - 1)
		return (used);
	va_start(ap, fmt);
	n = vsnprintf(buf + used, size - used, fmt, ap);
	va_end(ap);
	if (n < 0)
		return (used);
	if ((size_t)n >= size - used)
		return (size - 1);
	return (used + (size_t)n);
}

static void
flag_letters(uint8_t flags, char *out)
{
	static const char letters[] = "FSRPAUEW";
	int i, n = 0;

	for (i = 0; i < 8; i++)
		if (flags & (1U << i))
			out[n++] = letters[i];
	if (flags & 0x100U)
		out[n++] = 'e';
	out[n] = '\0';
}

static const char *
action_name(uint8_t action)
{
	switch (action) {
	case PF_PASS: return ("pass");
	case PF_DROP: return ("block");
	case PF_SCRUB: return ("scrub");
	case PF_MATCH: return ("match");
	case PF_AFRT: return ("af-rt");
	case PF_RT: return ("route");
	case PF_NAT: return ("nat");
	case PF_RDR: return ("rdr");
	case PF_BINAT: return ("binat");
	case PF_SYNPROXY_DROP: return ("synproxy drop");
	case PF_DEFER: return ("defer");
	default: return ("unknown");
	}
}

static void
rule_text(const struct pf_rule_w *r, const char *anchor, char *out, size_t size)
{
	char src[128], dst[128], sport[96], dport[96], pbuf[32], f1[16], f2[16], ob[320];
	size_t n = 0, o = 0;
	bool any_src, any_dst, is_anchor = anchor != NULL && anchor[0] != '\0';
	int i;

#define OPT(...) do { if (o > 0) o = append(ob, sizeof(ob), o, ", "); o = append(ob, sizeof(ob), o, __VA_ARGS__); } while (0)
	ob[0] = '\0';
	addr_text(r, &r->src.addr, src, sizeof(src));
	addr_text(r, &r->dst.addr, dst, sizeof(dst));
	port_text(&r->src, r->proto, sport, sizeof(sport));
	port_text(&r->dst, r->proto, dport, sizeof(dport));
	any_src = strcmp(src, "any") == 0 && !r->src.neg && sport[0] == '\0';
	any_dst = strcmp(dst, "any") == 0 && !r->dst.neg && dport[0] == '\0';
	out[0] = '\0';
	if (anchor != NULL && anchor[0] != '\0') {
		n = append(out, size, n, "anchor \"%s\"", anchor);
	} else {
		n = append(out, size, n, "%s", action_name(r->action));
		if (r->action == PF_DROP) {
			if (r->rule_flag & PFRULE_RETURN)
				n = append(out, size, n, " return");
			else if (r->rule_flag & PFRULE_RETURNRST)
				n = append(out, size, n, " return-rst");
			else if (r->rule_flag & PFRULE_RETURNICMP)
				n = append(out, size, n, " return-icmp");
			else
				n = append(out, size, n, " drop");
		}
	}
	if (r->direction == PF_IN)
		n = append(out, size, n, " in");
	else if (r->direction == PF_OUT)
		n = append(out, size, n, " out");
	if (r->log)
		n = append(out, size, n, " log");
	if (r->quick)
		n = append(out, size, n, " quick");
	if (r->ifname != NULL && r->ifname[0] != '\0')
		n = append(out, size, n, " on %s%s", r->if_not ? "! " : "", r->ifname);
	if (r->af == AF_INET)
		n = append(out, size, n, " inet");
	else if (r->af == AF_INET6)
		n = append(out, size, n, " inet6");
	if (r->proto != 0)
		n = append(out, size, n, " proto %s", proto_name(r->proto, pbuf, sizeof(pbuf)));
	if (any_src && any_dst) {
		n = append(out, size, n, " all");
	} else {
		n = append(out, size, n, " from %s%s", r->src.neg ? "! " : "", src);
		if (sport[0] != '\0')
			n = append(out, size, n, " port %s", sport);
		n = append(out, size, n, " to %s%s", r->dst.neg ? "! " : "", dst);
		if (dport[0] != '\0')
			n = append(out, size, n, " port %s", dport);
	}
	if (r->rcv_ifname != NULL && r->rcv_ifname[0] != '\0')
		n = append(out, size, n, " received-on %s%s", r->rcv_ifnot ? "! " : "", r->rcv_ifname);
	if (r->flagset != 0) {
		flag_letters(r->flags, f1);
		flag_letters(r->flagset, f2);
		n = append(out, size, n, " flags %s/%s", f1, f2);
	} else if (r->action == PF_PASS && (r->proto == 0 || r->proto == IPPROTO_TCP) && r->keep_state != 0 &&
	    !(r->rule_flag & PFRULE_FRAGMENT) && (anchor == NULL || anchor[0] == '\0')) {
		n = append(out, size, n, " flags any");
	}
	if (r->action == PF_SCRUB) {
		if (!(r->rule_flag & PFRULE_FRAGMENT_NOREASS))
			n = append(out, size, n, " fragment reassemble");
		if (r->min_ttl != 0)
			n = append(out, size, n, " min-ttl %u", (unsigned int)r->min_ttl);
		if (r->max_mss != 0)
			n = append(out, size, n, " max-mss %u", (unsigned int)r->max_mss);
		if (r->rule_flag & PFRULE_NODF)
			n = append(out, size, n, " no-df");
		if (r->rule_flag & PFRULE_RANDOMID)
			n = append(out, size, n, " random-id");
		if (r->rule_flag & PFRULE_REASSEMBLE_TCP)
			n = append(out, size, n, " reassemble tcp");
	} else if ((r->action == PF_PASS || r->action == PF_MATCH) && !is_anchor) {
		if (r->keep_state == PF_STATE_NORMAL)
			n = append(out, size, n, " keep state");
		else if (r->keep_state == PF_STATE_MODULATE)
			n = append(out, size, n, " modulate state");
		else if (r->keep_state == PF_STATE_SYNPROXY)
			n = append(out, size, n, " synproxy state");
		else if (r->action == PF_PASS)
			n = append(out, size, n, " no state");
	}
	if (r->max_states != 0)
		OPT("max %u", r->max_states);
	if (r->rule_flag & PFRULE_NOSYNC)
		OPT("no-sync");
	if (r->rule_flag & (PFRULE_SRCTRACK | PFRULE_RULESRCTRACK))
		OPT("source-track%s", (r->rule_flag & PFRULE_RULESRCTRACK) ? " rule" : "");
	if (r->max_src_states != 0)
		OPT("max-src-states %u", r->max_src_states);
	if (r->max_src_conn != 0)
		OPT("max-src-conn %u", r->max_src_conn);
	if (r->max_src_conn_rate_limit != 0)
		OPT("max-src-conn-rate %u/%u", r->max_src_conn_rate_limit, r->max_src_conn_rate_secs);
	if (r->max_src_nodes != 0)
		OPT("max-src-nodes %u", r->max_src_nodes);
	if (o > 0)
		n = append(out, size, n, " (%s)", ob);
	if (r->tagname != NULL && r->tagname[0] != '\0')
		n = append(out, size, n, " tag %s", r->tagname);
	if (r->qname != NULL && r->qname[0] != '\0')
		n = append(out, size, n, " queue %s", r->qname);
	for (i = 0; i < r->labels.count; i++)
		n = append(out, size, n, " label \"%s\"", r->labels.label[i]);
#undef OPT
}

/* ---- the rule walk ---- */

typedef void (*rule_visit)(const struct pf_rule_w *r, const char *anchor, int ruleset, uint32_t number, int *emitted);

static void
walk_rules(rule_visit visit)
{
	static const struct { uint8_t action; int ruleset; } sets[] = {{PF_SCRUB, 0}, {PF_PASS, 1}};
	struct snl_state ss;
	uint16_t family;
	size_t s;
	int emitted = 0;

	nl_open(&ss, &family);
	for (s = 0; s < nitems(sets); s++) {
		struct snl_writer nw;
		struct pf_getrules_w gr;
		uint32_t i;

		memset(&gr, 0, sizeof(gr));
		snl_init_writer(&ss, &nw);
		if (snl_create_genl_msg_request(&nw, family, PFNL_CMD_GETRULES) == NULL)
			fail();
		snl_add_msg_attr_string(&nw, PF_GR_ANCHOR, "");
		snl_add_msg_attr_u8(&nw, PF_GR_ACTION, sets[s].action);
		nl_call(&ss, &nw, &getrules_parser, &gr);
		snl_clear_lb(&ss);
		for (i = 0; i < gr.nr; i++) {
			struct pf_rule_w rule;

			if (emitted >= MAX_RULES)
				break;
			memset(&rule, 0, sizeof(rule));
			snl_init_writer(&ss, &nw);
			if (snl_create_genl_msg_request(&nw, family, PFNL_CMD_GETRULE) == NULL)
				fail();
			snl_add_msg_attr_string(&nw, PF_GR_ANCHOR, "");
			snl_add_msg_attr_u8(&nw, PF_GR_ACTION, sets[s].action);
			snl_add_msg_attr_u32(&nw, PF_GR_NR, i);
			snl_add_msg_attr_u32(&nw, PF_GR_TICKET, gr.ticket);
			snl_add_msg_attr_u8(&nw, PF_GR_CLEAR, 0);
			nl_call(&ss, &nw, &getrule_parser, &rule);
			visit(&rule, rule.anchor_call, sets[s].ruleset, i, &emitted);
			snl_clear_lb(&ss);
		}
	}
	snl_free(&ss);
}

static void
emit_endpoint(const struct pf_rule_w *r, const struct pf_raddr *a)
{
	char text[128], port[96];
	int first = 1;

	addr_text(r, &a->addr, text, sizeof(text));
	port_text(a, r->proto, port, sizeof(port));
	put("{", 1);
	jkey("address", &first);
	jstr(text);
	jkey("negate", &first);
	put(a->neg ? "true" : "false", a->neg ? 4 : 5);
	jkey("port", &first);
	jstr(port);
	jkey("port_low", &first);
	putf("%u", a->op == PF_OP_NONE ? 0U : (unsigned int)ntohs(a->port0));
	jkey("port_high", &first);
	putf("%u", a->op == PF_OP_NONE ? 0U : (unsigned int)ntohs(a->port1));
	put("}", 1);
}

static void
visit_rule(const struct pf_rule_w *r, const char *anchor, int ruleset, uint32_t number, int *emitted)
{
	char text[1024], pbuf[32];
	int first = 1, i;
	const char *keep = r->keep_state == PF_STATE_NORMAL ? "keep" : r->keep_state == PF_STATE_MODULATE ? "modulate" :
	    r->keep_state == PF_STATE_SYNPROXY ? "synproxy" : "none";

	rule_text(r, anchor, text, sizeof(text));
	if ((*emitted)++ > 0)
		put(",", 1);
	put("{", 1);
	jkey("ruleset", &first);
	jstr(ruleset == 0 ? "scrub" : "filter");
	jkey("number", &first);
	putf("%u", (unsigned int)number);
	jkey("action", &first);
	jstr(action_name(r->action));
	jkey("direction", &first);
	jstr(r->direction == PF_IN ? "in" : r->direction == PF_OUT ? "out" : "any");
	jkey("quick", &first);
	put(r->quick ? "true" : "false", r->quick ? 4 : 5);
	jkey("log", &first);
	put(r->log ? "true" : "false", r->log ? 4 : 5);
	jkey("interface", &first);
	jstr(r->ifname != NULL ? r->ifname : "");
	jkey("interface_not", &first);
	put(r->if_not ? "true" : "false", r->if_not ? 4 : 5);
	jkey("family", &first);
	jstr(r->af == AF_INET ? "inet" : r->af == AF_INET6 ? "inet6" : "any");
	jkey("protocol", &first);
	jstr(r->proto == 0 ? "" : proto_name(r->proto, pbuf, sizeof(pbuf)));
	jkey("source", &first);
	emit_endpoint(r, &r->src);
	jkey("destination", &first);
	emit_endpoint(r, &r->dst);
	jkey("keep_state", &first);
	jstr(keep);
	jkey("label", &first);
	jstr(r->labels.count > 0 ? r->labels.label[0] : "");
	jkey("labels", &first);
	put("[", 1);
	for (i = 0; i < r->labels.count; i++) {
		if (i > 0)
			put(",", 1);
		jstr(r->labels.label[i]);
	}
	put("]", 1);
	jkey("anchor", &first);
	jstr(anchor != NULL ? anchor : "");
	jkey("evaluations", &first);
	putf("%ju", (uintmax_t)r->evaluations);
	jkey("packets", &first);
	putf("%ju", (uintmax_t)r->packets_in + (uintmax_t)r->packets_out);
	jkey("bytes", &first);
	putf("%ju", (uintmax_t)r->bytes_in + (uintmax_t)r->bytes_out);
	jkey("packets_in", &first);
	putf("%ju", (uintmax_t)r->packets_in);
	jkey("packets_out", &first);
	putf("%ju", (uintmax_t)r->packets_out);
	jkey("bytes_in", &first);
	putf("%ju", (uintmax_t)r->bytes_in);
	jkey("bytes_out", &first);
	putf("%ju", (uintmax_t)r->bytes_out);
	jkey("states", &first);
	putf("%ju", (uintmax_t)r->states_cur);
	jkey("state_creations", &first);
	putf("%ju", (uintmax_t)r->states_total);
	jkey("rule_flags", &first);
	putf("%u", (unsigned int)r->rule_flag);
	jkey("scrub_flags", &first);
	putf("%u", (unsigned int)r->scrub_flags);
	jkey("rule", &first);
	jstr(text);
	put("}", 1);
}

void
emit_pf_rules(void)
{
	put("[", 1);
	walk_rules(visit_rule);
	put("]", 1);
}

static void
visit_label(const struct pf_rule_w *r, const char *anchor __unused, int ruleset __unused, uint32_t number __unused,
    int *emitted)
{
	int i;

	for (i = 0; i < r->labels.count; i++) {
		int first = 1;

		if ((*emitted)++ > 0)
			put(",", 1);
		put("{", 1);
		jkey("label", &first);
		jstr(r->labels.label[i]);
		jkey("evaluations", &first);
		putf("%ju", (uintmax_t)r->evaluations);
		jkey("packets", &first);
		putf("%ju", (uintmax_t)r->packets_in + (uintmax_t)r->packets_out);
		jkey("bytes", &first);
		putf("%ju", (uintmax_t)r->bytes_in + (uintmax_t)r->bytes_out);
		jkey("packets_in", &first);
		putf("%ju", (uintmax_t)r->packets_in);
		jkey("bytes_in", &first);
		putf("%ju", (uintmax_t)r->bytes_in);
		jkey("packets_out", &first);
		putf("%ju", (uintmax_t)r->packets_out);
		jkey("bytes_out", &first);
		putf("%ju", (uintmax_t)r->bytes_out);
		jkey("states", &first);
		putf("%ju", (uintmax_t)r->states_cur);
		jkey("creations", &first);
		putf("%ju", (uintmax_t)r->states_total);
		put("}", 1);
	}
}

void
emit_pf_labels(void)
{
	put("[", 1);
	walk_rules(visit_label);
	put("]", 1);
}

/* ---- source tracking nodes (`pfctl -s Sources`) ---- */

struct pf_threshold_w {
	uint32_t	limit, seconds, count, last;
};

struct pf_node_w {
	uint8_t			addr[16], raddr[16];
	uint8_t			addr_len, raddr_len;
	uint32_t		rule_nr, states, connections;
	uint64_t		bytes_in, bytes_out, packets_in, packets_out, creation, expire;
	uint8_t			af, raf, rule_type, node_type;
	struct pf_threshold_w	rate;
};

#define	_OUT(_field)	offsetof(struct pf_threshold_w, _field)
static const struct snl_attr_parser threshold_attrs[] = {
	{ .type = PF_TH_LIMIT, .off = _OUT(limit), .cb = snl_attr_get_uint32 },
	{ .type = PF_TH_SECONDS, .off = _OUT(seconds), .cb = snl_attr_get_uint32 },
	{ .type = PF_TH_COUNT, .off = _OUT(count), .cb = snl_attr_get_uint32 },
	{ .type = PF_TH_LAST, .off = _OUT(last), .cb = snl_attr_get_uint32 },
};
SNL_DECLARE_ATTR_PARSER(threshold_parser, threshold_attrs);
#undef _OUT

/* A node address is either the raw address attribute or a nested pf_addr_type_t wrapper holding it. */
static bool
parse_node_addr(struct snl_state *ss __unused, struct nlattr *nla, const void *arg __unused, void *target)
{
	uint32_t n = NLA_DATA_LEN(nla);

	if (n == 16 || n == 4) {
		memcpy(target, NLA_DATA(nla), n);
		return (true);
	}
	return (false);
}

#define	_OUT(_field)	offsetof(struct pf_node_w, _field)
static const struct snl_attr_parser node_attrs[] = {
	{ .type = PF_SN_ADDR, .off = _OUT(addr), .cb = parse_node_addr },
	{ .type = PF_SN_RADDR, .off = _OUT(raddr), .cb = parse_node_addr },
	{ .type = PF_SN_RULE_NR, .off = _OUT(rule_nr), .cb = snl_attr_get_uint32 },
	{ .type = PF_SN_BYTES_IN, .off = _OUT(bytes_in), .cb = snl_attr_get_uint64 },
	{ .type = PF_SN_BYTES_OUT, .off = _OUT(bytes_out), .cb = snl_attr_get_uint64 },
	{ .type = PF_SN_PACKETS_IN, .off = _OUT(packets_in), .cb = snl_attr_get_uint64 },
	{ .type = PF_SN_PACKETS_OUT, .off = _OUT(packets_out), .cb = snl_attr_get_uint64 },
	{ .type = PF_SN_STATES, .off = _OUT(states), .cb = snl_attr_get_uint32 },
	{ .type = PF_SN_CONNECTIONS, .off = _OUT(connections), .cb = snl_attr_get_uint32 },
	{ .type = PF_SN_AF, .off = _OUT(af), .cb = snl_attr_get_uint8 },
	{ .type = PF_SN_RULE_TYPE, .off = _OUT(rule_type), .cb = snl_attr_get_uint8 },
	{ .type = PF_SN_CREATION, .off = _OUT(creation), .cb = snl_attr_get_uint64 },
	{ .type = PF_SN_EXPIRE, .off = _OUT(expire), .cb = snl_attr_get_uint64 },
	{ .type = PF_SN_CONNECTION_RATE, .off = _OUT(rate), .arg = &threshold_parser, .cb = snl_attr_get_nested },
	{ .type = PF_SN_RAF, .off = _OUT(raf), .cb = snl_attr_get_uint8 },
	{ .type = PF_SN_NODE_TYPE, .off = _OUT(node_type), .cb = snl_attr_get_uint8 },
};
#undef _OUT
SNL_DECLARE_GENL_PARSER(node_parser, node_attrs);

static void
node_addr_text(const uint8_t *addr, int af, char *out, size_t size)
{
	out[0] = '\0';
	if (af == AF_INET || af == AF_INET6)
		if (inet_ntop(af, addr, out, (socklen_t)size) == NULL)
			out[0] = '\0';
}

void
emit_pf_sources(void)
{
	struct snl_state ss;
	struct snl_writer nw;
	struct nlmsghdr *hdr;
	struct snl_errmsg_data e = {};
	uint16_t family;
	uint32_t seq;
	int emitted = 0;

	nl_open(&ss, &family);
	snl_init_writer(&ss, &nw);
	if (snl_create_genl_msg_request(&nw, family, PFNL_CMD_GET_SRCNODES) == NULL ||
	    (hdr = snl_finalize_msg(&nw)) == NULL)
		fail();
	seq = hdr->nlmsg_seq;
	if (!snl_send_message(&ss, hdr))
		fail();
	put("[", 1);
	while ((hdr = snl_read_reply_multi(&ss, seq, &e)) != NULL) {
		struct pf_node_w n;
		char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
		int first = 1;

		memset(&n, 0, sizeof(n));
		if (!snl_parse_nlmsg(&ss, hdr, &node_parser, &n)) {
			snl_clear_lb(&ss);
			continue;
		}
		if (emitted >= MAX_NODES) {
			snl_clear_lb(&ss);
			continue;
		}
		node_addr_text(n.addr, n.af, src, sizeof(src));
		node_addr_text(n.raddr, n.raf != 0 ? n.raf : n.af, dst, sizeof(dst));
		if (emitted++ > 0)
			put(",", 1);
		put("{", 1);
		jkey("source", &first);
		jstr(src);
		jkey("destination", &first);
		jstr(dst);
		jkey("family", &first);
		jstr(n.af == AF_INET6 ? "inet6" : "inet");
		jkey("states", &first);
		putf("%u", n.states);
		jkey("connections", &first);
		putf("%u", n.connections);
		jkey("rule", &first);
		putf("%u", n.rule_nr);
		jkey("rule_type", &first);
		putf("%u", (unsigned int)n.rule_type);
		jkey("node_type", &first);
		putf("%u", (unsigned int)n.node_type);
		jkey("creation", &first);
		putf("%ju", (uintmax_t)n.creation);
		jkey("expire", &first);
		putf("%ju", (uintmax_t)n.expire);
		jkey("packets_in", &first);
		putf("%ju", (uintmax_t)n.packets_in);
		jkey("packets_out", &first);
		putf("%ju", (uintmax_t)n.packets_out);
		jkey("bytes_in", &first);
		putf("%ju", (uintmax_t)n.bytes_in);
		jkey("bytes_out", &first);
		putf("%ju", (uintmax_t)n.bytes_out);
		jkey("rate", &first);
		putf("{\"count\":%u,\"limit\":%u,\"seconds\":%u,\"last\":%u}", n.rate.count, n.rate.limit, n.rate.seconds,
		    n.rate.last);
		put("}", 1);
		snl_clear_lb(&ss);
	}
	if (e.error != 0)
		fail();
	put("]", 1);
	snl_free(&ss);
}
