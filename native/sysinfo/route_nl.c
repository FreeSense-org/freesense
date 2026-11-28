/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 *
 * The kernel routing table (FIB) through a read-only netlink route dump.
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netlink/netlink.h>
#include <netlink/netlink_route.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_route.h>
#include <netlink/netlink_snl_route_parsers.h>

#include <arpa/inet.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sysinfo.h"

#define MAX_ROUTES	65536
#define MAX_FIB		255

static const struct { unsigned int bit; char letter; } flag_letters[] = {
	{RTF_UP, 'U'}, {RTF_GATEWAY, 'G'}, {RTF_HOST, 'H'}, {RTF_REJECT, 'R'},
	{RTF_DYNAMIC, 'D'}, {RTF_MODIFIED, 'M'}, {RTF_DONE, 'd'}, {RTF_XRESOLVE, 'X'},
	{RTF_STATIC, 'S'}, {RTF_BLACKHOLE, 'B'}, {RTF_PROTO1, '1'}, {RTF_PROTO2, '2'},
	{RTF_PROTO3, '3'}, {RTF_BROADCAST, 'b'}, {RTF_LOCAL, 'L'},
};

static int
sockaddr_text(const struct sockaddr *sa, char *text, size_t size)
{
	if (sa == NULL)
		return 0;
	if (sa->sa_family == AF_INET)
		return inet_ntop(AF_INET, &((const struct sockaddr_in *)(const void *)sa)->sin_addr, text,
		    (socklen_t)size) != NULL;
	if (sa->sa_family == AF_INET6) {
		struct in6_addr addr = ((const struct sockaddr_in6 *)(const void *)sa)->sin6_addr;

		if (IN6_IS_ADDR_LINKLOCAL(&addr) || IN6_IS_ADDR_MC_LINKLOCAL(&addr)) {
			addr.s6_addr[2] = 0;
			addr.s6_addr[3] = 0;
		}
		return inet_ntop(AF_INET6, &addr, text, (socklen_t)size) != NULL;
	}
	return 0;
}

static unsigned int
interface_mtu(int sock, const char *name)
{
	struct ifreq ifr;

	if (sock < 0 || name[0] == '\0')
		return 0;
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	return ioctl(sock, SIOCGIFMTU, &ifr) == 0 ? (unsigned int)ifr.ifr_mtu : 0;
}

void
emit_routes(const char *family_name, const char *fib_text)
{
	int family = family_arg(family_name);
	uint32_t fib = 0;
	struct snl_state ss;
	struct snl_writer nw;
	struct nlmsghdr *hdr;
	struct snl_errmsg_data e = {};
	struct rtmsg *rtm;
	uint32_t seq;
	int count = 0;
	int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (fib_text != NULL) {
		char *end;
		long v = strtol(fib_text, &end, 10);

		if (*fib_text == '\0' || *end != '\0' || v < 0 || v > MAX_FIB)
			fail();
		fib = (uint32_t)v;
	}
	if (!snl_init(&ss, NETLINK_ROUTE))
		fail();
	snl_init_writer(&ss, &nw);
	hdr = snl_create_msg_request(&nw, NL_RTM_GETROUTE);
	if (hdr == NULL)
		fail();
	hdr->nlmsg_flags |= NLM_F_DUMP;
	rtm = snl_reserve_msg_object(&nw, struct rtmsg);
	if (rtm == NULL)
		fail();
	rtm->rtm_family = (uint8_t)family;
	snl_add_msg_attr_u32(&nw, NL_RTA_TABLE, fib);
	if ((hdr = snl_finalize_msg(&nw)) == NULL)
		fail();
	seq = hdr->nlmsg_seq;
	if (!snl_send_message(&ss, hdr))
		fail();
	put("[", 1);
	while ((hdr = snl_read_reply_multi(&ss, seq, &e)) != NULL) {
		struct snl_parsed_route r;
		char text[INET6_ADDRSTRLEN], gateway[64], ifname[IF_NAMESIZE];
		size_t i;
		int first = 1, any = 0, prefix;
		unsigned int flags, mtu;

		memset(&r, 0, sizeof(r));
		if (!snl_parse_nlmsg(&ss, hdr, &snl_rtm_route_parser, &r) || r.rtm_family != family ||
		    !sockaddr_text(r.rta_dst, text, sizeof(text))) {
			snl_clear_lb(&ss);
			continue;
		}
		if (count >= MAX_ROUTES) {
			snl_clear_lb(&ss);
			break;
		}
		if (r.rta_gw != NULL && sockaddr_text(r.rta_gw, gateway, sizeof(gateway)))
			;
		else
			snprintf(gateway, sizeof(gateway), "link#%u", (unsigned int)r.rta_oif);
		prefix = r.rtm_dst_len;
		/* Like netstat: an installed route is up, and one with an address gateway is a gateway route. */
		flags = r.rta_rtflags | RTF_UP | (r.rta_gw != NULL ? RTF_GATEWAY : 0);
		if (if_indextoname(r.rta_oif, ifname) == NULL)
			ifname[0] = '\0';
		mtu = r.rtax_mtu != 0 ? r.rtax_mtu : interface_mtu(sock, ifname);
		if (count++ > 0)
			put(",", 1);
		put("{", 1);
		jkey("destination", &first);
		jstr(text);
		jkey("prefix", &first);
		putf("%d", prefix);
		jkey("gateway", &first);
		jstr(gateway);
		jkey("flags", &first);
		put("[", 1);
		for (i = 0; i < nitems(flag_letters); i++) {
			char letter[2] = {flag_letters[i].letter, '\0'};

			if (flags & flag_letters[i].bit) {
				if (any)
					put(",", 1);
				any = 1;
				jstr(letter);
			}
		}
		put("]", 1);
		jkey("interface", &first);
		jstr(ifname);
		jkey("mtu", &first);
		putf("%u", mtu);
		jkey("weight", &first);
		putf("%u", r.rtax_weight != 0 ? (unsigned int)r.rtax_weight : 1U);
		jkey("metric", &first);
		putf("%u", (unsigned int)r.rta_metric);
		jkey("expire", &first);
		putf("%u", (unsigned int)r.rta_expire);
		jkey("nhop", &first);
		putf("%u", (unsigned int)r.rta_nh_id);
		jkey("nhop_kidx", &first);
		putf("%u", (unsigned int)r.rta_knh_id);
		put("}", 1);
		snl_clear_lb(&ss);
	}
	if (e.error != 0)
		fail();
	put("]", 1);
	if (sock >= 0)
		close(sock);
	snl_free(&ss);
}
