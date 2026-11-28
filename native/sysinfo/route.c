/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Routing table and neighbour caches from the routing-socket sysctl (NET_RT_*).
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "sysinfo.h"

#define MAX_ROUTES	65536

static size_t
sa_size(const struct sockaddr *sa)
{
	return sa->sa_len == 0 ? sizeof(long) : roundup((size_t)sa->sa_len, sizeof(long));
}

struct rt_item {
	const struct rt_msghdr *hdr;
	const struct sockaddr *sa[RTAX_MAX];
};

int
family_arg(const char *name)
{
	if (strcmp(name, "inet") == 0)
		return AF_INET;
	if (strcmp(name, "inet6") == 0)
		return AF_INET6;
	fail();
}

static char *
fetch_routes(int family, int what, int flags, int fib, size_t *len)
{
	int mib[7] = {CTL_NET, PF_ROUTE, 0, family, what, flags, fib};
	char *buf = NULL;
	int attempt;

	for (attempt = 0; attempt < 4; attempt++) {
		size_t need = 0;

		u_int miblen = fib < 0 ? nitems(mib) - 1 : nitems(mib);

		if (sysctl(mib, miblen, NULL, &need, NULL, 0) != 0)
			fail();
		need += need / 8 + 4096;
		if (need > OUTPUT_LIMIT * 8U)
			fail();
		buf = realloc(buf, need);
		if (buf == NULL)
			fail();
		*len = need;
		if (sysctl(mib, miblen, buf, len, NULL, 0) == 0)
			return buf;
		if (errno != ENOMEM)
			fail();
	}
	fail();
}

static int
next_item(const char *buf, size_t len, size_t *offset, struct rt_item *item)
{
	const struct rt_msghdr *rtm;
	const char *cursor;
	int i;

	if (len - *offset < sizeof(*rtm))
		return 0;
	rtm = (const struct rt_msghdr *)(const void *)(buf + *offset);
	if (rtm->rtm_msglen < sizeof(*rtm) || rtm->rtm_msglen > len - *offset ||
	    rtm->rtm_version != RTM_VERSION)
		fail();
	memset(item, 0, sizeof(*item));
	item->hdr = rtm;
	cursor = (const char *)(rtm + 1);
	for (i = 0; i < RTAX_MAX; i++) {
		const struct sockaddr *sa;

		if (!(rtm->rtm_addrs & (1 << i)))
			continue;
		if ((size_t)(buf + *offset + rtm->rtm_msglen - cursor) < sizeof(struct sockaddr))
			fail();
		sa = (const struct sockaddr *)(const void *)cursor;
		if ((size_t)(buf + *offset + rtm->rtm_msglen - cursor) < sa_size(sa))
			fail();
		item->sa[i] = sa;
		cursor += sa_size(sa);
	}
	*offset += rtm->rtm_msglen;
	return 1;
}

/* A link-level sockaddr in a routing message may be shorter than struct sockaddr_dl; read only what it holds. */
static int
link_info(const struct sockaddr *sa, unsigned int *index, int *has_mac, unsigned char mac[6], int *type)
{
	const struct sockaddr_dl *dl = (const struct sockaddr_dl *)(const void *)sa;
	size_t head = offsetof(struct sockaddr_dl, sdl_data);

	if (sa->sa_family != AF_LINK || sa->sa_len < head)
		return 0;
	*index = dl->sdl_index;
	*type = dl->sdl_type;
	*has_mac = 0;
	if (dl->sdl_alen == 6 && head + dl->sdl_nlen + 6 <= sa->sa_len) {
		memcpy(mac, (const char *)dl->sdl_data + dl->sdl_nlen, 6);
		*has_mac = 1;
	}
	return 1;
}

/* Address text of an inet/inet6 sockaddr with the embedded link-local scope removed; empty on other families. */
static int
address_text(const struct sockaddr *sa, char *text, size_t size)
{
	if (sa == NULL)
		return 0;
	if (sa->sa_family == AF_INET && sa->sa_len >= sizeof(struct sockaddr_in)) {
		const struct sockaddr_in *a = (const struct sockaddr_in *)(const void *)sa;

		return inet_ntop(AF_INET, &a->sin_addr, text, (socklen_t)size) != NULL;
	}
	if (sa->sa_family == AF_INET6 && sa->sa_len >= sizeof(struct sockaddr_in6)) {
		struct in6_addr addr = ((const struct sockaddr_in6 *)(const void *)sa)->sin6_addr;

		if (IN6_IS_ADDR_LINKLOCAL(&addr) || IN6_IS_ADDR_MC_LINKLOCAL(&addr)) {
			addr.s6_addr[2] = 0;
			addr.s6_addr[3] = 0;
		}
		return inet_ntop(AF_INET6, &addr, text, (socklen_t)size) != NULL;
	}
	return 0;
}

static char
nd_state_letter(int state)
{
	switch (state) {
	case ND6_LLINFO_NOSTATE: return 'N';
	case ND6_LLINFO_INCOMPLETE: return 'I';
	case ND6_LLINFO_REACHABLE: return 'R';
	case ND6_LLINFO_STALE: return 'S';
	case ND6_LLINFO_DELAY: return 'D';
	case ND6_LLINFO_PROBE: return 'P';
	default: return '\0';
	}
}

void
emit_neighbours(const char *family_name)
{
	int family = family_arg(family_name), sock = -1;
	size_t len, offset = 0;
	char *buf, text[INET6_ADDRSTRLEN], ifname[IF_NAMESIZE];
	struct rt_item item;
	int count = 0;
	struct timespec mono;
	time_t now;

	/* Neighbour expiry is kept in kernel uptime seconds, as arp(8) reads it. */
	if (clock_gettime(CLOCK_MONOTONIC, &mono) != 0)
		fail();
	now = mono.tv_sec;
	buf = fetch_routes(family, NET_RT_FLAGS, RTF_LLINFO, -1, &len);
	if (family == AF_INET6 && (sock = socket(AF_INET6, SOCK_DGRAM, 0)) < 0)
		fail();
	put("[", 1);
	while (next_item(buf, len, &offset, &item)) {
		const struct rt_msghdr *r = item.hdr;
		unsigned int index = 0;
		unsigned char mac[6];
		int first = 1, incomplete, has_mac = 0, type = 0;
		long expire;

		if (item.sa[RTAX_DST] == NULL || item.sa[RTAX_DST]->sa_family != family ||
		    item.sa[RTAX_GATEWAY] == NULL ||
		    !link_info(item.sa[RTAX_GATEWAY], &index, &has_mac, mac, &type))
			continue;
		if (count >= MAX_ROUTES)
			break;
		if (!address_text(item.sa[RTAX_DST], text, sizeof(text)))
			continue;
		if (count++ > 0)
			put(",", 1);
		incomplete = !has_mac;
		expire = r->rtm_rmx.rmx_expire == 0 ? 0 :
		    (long)(r->rtm_rmx.rmx_expire > (u_long)now ? r->rtm_rmx.rmx_expire - (u_long)now : 0);
		put("{", 1);
		jkey("ip", &first);
		jstr(text);
		jkey("mac", &first);
		if (incomplete)
			put("null", 4);
		else {
			snprintf(text, sizeof(text), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
			jstr(text);
		}
		jkey("interface", &first);
		jstr(if_indextoname(index != 0 ? index : r->rtm_index, ifname) != NULL ? ifname : "");
		jkey("expires", &first);
		if (r->rtm_rmx.rmx_expire == 0)
			put("null", 4);
		else
			putf("%ld", expire);
		jkey("permanent", &first);
		if (r->rtm_rmx.rmx_expire == 0 && !incomplete)
			put("true", 4);
		else
			put("false", 5);
		jkey("incomplete", &first);
		if (incomplete)
			put("true", 4);
		else
			put("false", 5);
		jkey("type", &first);
		jstr(type == IFT_ETHER ? "ethernet" : "other");
		if (family == AF_INET6) {
			struct in6_nbrinfo ni;
			char letter[2] = {'\0', '\0'};
			int have = 0;

			memset(&ni, 0, sizeof(ni));
			if (if_indextoname(index != 0 ? index : r->rtm_index, ni.ifname) != NULL) {
				ni.addr = ((const struct sockaddr_in6 *)(const void *)item.sa[RTAX_DST])->sin6_addr;
				if (ioctl(sock, SIOCGNBRINFO_IN6, &ni) == 0 && nd_state_letter(ni.state) != '\0') {
					letter[0] = nd_state_letter(ni.state);
					have = 1;
				}
			}
			jkey("state", &first);
			jstr(have ? letter : "");
			jkey("router", &first);
			if (have && ni.isrouter)
				put("true", 4);
			else
				put("false", 5);
		}
		put("}", 1);
	}
	put("]", 1);
	if (sock >= 0)
		close(sock);
	free(buf);
}
