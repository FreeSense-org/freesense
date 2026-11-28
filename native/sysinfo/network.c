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
#include <sys/time.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <net/if_media.h>
#include <net/if_mib.h>
#include <sys/sockio.h>
#include <sys/ioctl.h>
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

#define MAX_INTERFACES	1024
#define MAX_ADDRESSES	128


static const struct { unsigned int bit; const char *name; } if_flag_names[] = {
	/* The names ifconfig(8) prints, in its order; IFF_NETLINK_1 is the netlink "lower layer up" bit it calls LOWER_UP. */
	{IFF_UP, "UP"}, {IFF_BROADCAST, "BROADCAST"}, {IFF_DEBUG, "DEBUG"}, {IFF_LOOPBACK, "LOOPBACK"},
	{IFF_POINTOPOINT, "POINTOPOINT"}, {IFF_RUNNING, "RUNNING"}, {IFF_NOARP, "NOARP"},
	{IFF_PROMISC, "PROMISC"}, {IFF_ALLMULTI, "ALLMULTI"}, {IFF_OACTIVE, "OACTIVE"},
	{IFF_SIMPLEX, "SIMPLEX"}, {IFF_LINK0, "LINK0"}, {IFF_LINK1, "LINK1"}, {IFF_LINK2, "LINK2"},
	{IFF_MULTICAST, "MULTICAST"}, {IFF_PPROMISC, "PPROMISC"}, {IFF_MONITOR, "MONITOR"},
	{IFF_STATICARP, "STATICARP"}, {IFF_STICKYARP, "STICKYARP"}, {IFF_NETLINK_1, "LOWER_UP"},
};

static int
prefix_length(const unsigned char *mask, size_t bytes)
{
	size_t i;
	int n = 0;

	for (i = 0; i < bytes; i++) {
		unsigned char b = mask[i];
		while (b & 0x80) {
			n++;
			b <<= 1;
		}
		if (b != 0)
			return n;
		if (mask[i] != 0xff)
			break;
	}
	return n;
}


/* ---------- capabilities, media and groups (ioctl, per interface) ---------- */

static const struct { unsigned int bit; const char *name; } cap_names[] = {
	{IFCAP_RXCSUM, "RXCSUM"}, {IFCAP_TXCSUM, "TXCSUM"}, {IFCAP_NETCONS, "NETCONS"},
	{IFCAP_VLAN_MTU, "VLAN_MTU"}, {IFCAP_VLAN_HWTAGGING, "VLAN_HWTAGGING"}, {IFCAP_JUMBO_MTU, "JUMBO_MTU"},
	{IFCAP_POLLING, "POLLING"}, {IFCAP_VLAN_HWCSUM, "VLAN_HWCSUM"}, {IFCAP_TSO4, "TSO4"}, {IFCAP_TSO6, "TSO6"},
	{IFCAP_LRO, "LRO"}, {IFCAP_WOL_UCAST, "WOL_UCAST"}, {IFCAP_WOL_MCAST, "WOL_MCAST"}, {IFCAP_WOL_MAGIC, "WOL_MAGIC"},
	{IFCAP_TOE4, "TOE4"}, {IFCAP_TOE6, "TOE6"}, {IFCAP_VLAN_HWFILTER, "VLAN_HWFILTER"},
	{IFCAP_VLAN_HWTSO, "VLAN_HWTSO"}, {IFCAP_LINKSTATE, "LINKSTATE"}, {IFCAP_NETMAP, "NETMAP"},
	{IFCAP_RXCSUM_IPV6, "RXCSUM_IPV6"}, {IFCAP_TXCSUM_IPV6, "TXCSUM_IPV6"}, {IFCAP_HWSTATS, "HWSTATS"},
	{IFCAP_TXRTLMT, "TXRTLMT"}, {IFCAP_HWRXTSTMP, "HWRXTSTMP"}, {IFCAP_MEXTPG, "MEXTPG"},
	{IFCAP_TXTLS4, "TXTLS4"}, {IFCAP_TXTLS6, "TXTLS6"}, {IFCAP_VXLAN_HWCSUM, "VXLAN_HWCSUM"},
	{IFCAP_VXLAN_HWTSO, "VXLAN_HWTSO"},
};

static void
emit_cap_list(unsigned int mask)
{
	size_t i;
	int any = 0;

	put("[", 1);
	for (i = 0; i < nitems(cap_names); i++)
		if (mask & cap_names[i].bit) {
			if (any)
				put(",", 1);
			any = 1;
			jstr(cap_names[i].name);
		}
	put("]", 1);
}

static const struct { int subtype; const char *name; } ether_subtypes[] = {
	{IFM_AUTO, "autoselect"}, {IFM_NONE, "none"}, {IFM_10_T, "10baseT/UTP"}, {IFM_10_2, "10base2/BNC"},
	{IFM_10_5, "10base5/AUI"}, {IFM_100_TX, "100baseTX"}, {IFM_100_FX, "100baseFX"}, {IFM_100_T4, "100baseT4"},
	{IFM_100_VG, "100baseVG"}, {IFM_100_T2, "100baseT2"}, {IFM_1000_SX, "1000baseSX"}, {IFM_10_STP, "10baseSTP"},
	{IFM_10_FL, "10baseFL"}, {IFM_1000_LX, "1000baseLX"}, {IFM_1000_CX, "1000baseCX"}, {IFM_1000_T, "1000baseT"},
	{IFM_10G_LR, "10Gbase-LR"}, {IFM_10G_SR, "10Gbase-SR"}, {IFM_10G_CX4, "10Gbase-CX4"},
	{IFM_2500_SX, "2500BaseSX"}, {IFM_10G_TWINAX, "10Gbase-Twinax"}, {IFM_10G_TWINAX_LONG, "10Gbase-Twinax-Long"},
	{IFM_10G_LRM, "10Gbase-LRM"}, {IFM_10G_T, "10Gbase-T"}, {IFM_40G_CR4, "40Gbase-CR4"}, {IFM_40G_SR4, "40Gbase-SR4"},
	{IFM_40G_LR4, "40Gbase-LR4"}, {IFM_1000_KX, "1000Base-KX"}, {IFM_OTHER, "Other"}, {IFM_10G_KX4, "10GBase-KX4"},
	{IFM_10G_KR, "10GBase-KR"}, {IFM_10G_CR1, "10GBase-CR1"}, {IFM_20G_KR2, "20GBase-KR2"},
	{IFM_2500_KX, "2500Base-KX"}, {IFM_2500_T, "2500Base-T"}, {IFM_5000_T, "5000Base-T"},
	{IFM_50G_PCIE, "PCIExpress-50G"}, {IFM_25G_PCIE, "PCIExpress-25G"}, {IFM_1000_SGMII, "1000Base-SGMII"},
	{IFM_10G_SFI, "10GBase-SFI"}, {IFM_40G_XLPPI, "40GBase-XLPPI"}, {IFM_1000_CX_SGMII, "1000Base-CX-SGMII"},
	{IFM_40G_KR4, "40GBase-KR4"}, {IFM_10G_ER, "10GBase-ER"}, {IFM_100G_CR4, "100GBase-CR4"},
	{IFM_100G_SR4, "100GBase-SR4"}, {IFM_100G_KR4, "100GBase-KR4"}, {IFM_100G_LR4, "100GBase-LR4"},
	{IFM_56G_R4, "56GBase-R4"}, {IFM_25G_CR, "25GBase-CR"}, {IFM_25G_KR, "25GBase-KR"}, {IFM_25G_SR, "25GBase-SR"},
	{IFM_50G_CR2, "50GBase-CR2"}, {IFM_50G_KR2, "50GBase-KR2"},
};

static void
emit_media(int sock, const char *name)
{
	struct ifmediareq ifm;
	size_t i;
	const char *subtype = NULL;
	char other[32];
	int first = 1, any = 0;

	memset(&ifm, 0, sizeof(ifm));
	strlcpy(ifm.ifm_name, name, sizeof(ifm.ifm_name));
	if (ioctl(sock, SIOCGIFMEDIA, &ifm) != 0)
		return;
	put(",\"media\":{", 10);
	jkey("status", &first);
	jstr(!(ifm.ifm_status & IFM_AVALID) ? "unknown" : (ifm.ifm_status & IFM_ACTIVE) ? "active" : "no carrier");
	if (IFM_TYPE(ifm.ifm_active) == IFM_ETHER) {
		for (i = 0; i < nitems(ether_subtypes); i++)
			if (ether_subtypes[i].subtype == IFM_SUBTYPE(ifm.ifm_active)) {
				subtype = ether_subtypes[i].name;
				break;
			}
		if (subtype == NULL) {
			snprintf(other, sizeof(other), "subtype-%d", IFM_SUBTYPE(ifm.ifm_active));
			subtype = other;
		}
		jkey("type", &first);
		jstr("ethernet");
		jkey("subtype", &first);
		jstr(subtype);
		jkey("options", &first);
		put("[", 1);
		if (ifm.ifm_active & IFM_FDX) {
			jstr("full-duplex");
			any = 1;
		}
		if (ifm.ifm_active & IFM_HDX) {
			put(any ? "," : "", any ? 1 : 0);
			jstr("half-duplex");
			any = 1;
		}
		if (ifm.ifm_active & IFM_FLOW) {
			put(any ? "," : "", any ? 1 : 0);
			jstr("flowcontrol");
		}
		put("]", 1);
	} else {
		jkey("type", &first);
		jstr(IFM_TYPE(ifm.ifm_active) == IFM_IEEE80211 ? "wireless" : "other");
	}
	put("}", 1);
}

static void
emit_caps(int sock, const char *name)
{
	struct ifreq ifr;

	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	if (ioctl(sock, SIOCGIFCAP, &ifr) != 0)
		return;
	put(",\"capabilities\":", 16);
	emit_cap_list((unsigned int)ifr.ifr_reqcap);
	put(",\"options\":", 11);
	emit_cap_list((unsigned int)ifr.ifr_curcap);
}

static void
emit_groups(int sock, const char *name)
{
	struct ifgroupreq ifgr;
	unsigned int i, n;
	int any = 0;

	memset(&ifgr, 0, sizeof(ifgr));
	strlcpy(ifgr.ifgr_name, name, sizeof(ifgr.ifgr_name));
	if (ioctl(sock, SIOCGIFGROUP, &ifgr) != 0 || ifgr.ifgr_len == 0 || ifgr.ifgr_len > 4096)
		return;
	ifgr.ifgr_groups = calloc(1, ifgr.ifgr_len);
	if (ifgr.ifgr_groups == NULL)
		fail();
	if (ioctl(sock, SIOCGIFGROUP, &ifgr) == 0) {
		n = ifgr.ifgr_len / sizeof(struct ifg_req);
		put(",\"groups\":[", 11);
		for (i = 0; i < n; i++) {
			if (any)
				put(",", 1);
			any = 1;
			jstr(ifgr.ifgr_groups[i].ifgrq_group);
		}
		put("]", 1);
	}
	free(ifgr.ifgr_groups);
}

/* Interface index, description and the original driver name (which a rename does not change). */
static void
emit_identity(int sock, const char *name)
{
	unsigned int index = if_nametoindex(name);
	struct ifreq ifr;
	char text[256], driver[IFNAMSIZ + 1];
	int mib[6] = {CTL_NET, PF_LINK, NETLINK_GENERIC, IFMIB_IFDATA, 0, IFDATA_DRIVERNAME};
	size_t len = sizeof(driver) - 1;

	if (index == 0)
		return;
	putf(",\"index\":%u", index);
	memset(&ifr, 0, sizeof(ifr));
	memset(text, 0, sizeof(text));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	ifr.ifr_buffer.length = sizeof(text) - 1;
	ifr.ifr_buffer.buffer = text;
	if (sock >= 0 && ioctl(sock, SIOCGIFDESCR, &ifr) == 0 && ifr.ifr_buffer.length > 0 &&
	    ifr.ifr_buffer.length < sizeof(text)) {
		text[ifr.ifr_buffer.length] = '\0';
		put(",\"description\":", 15);
		jstr(text);
	}
	mib[4] = (int)index;
	memset(driver, 0, sizeof(driver));
	if (sysctl(mib, nitems(mib), driver, &len, NULL, 0) == 0 && len > 0) {
		driver[sizeof(driver) - 1] = '\0';
		put(",\"drivername\":", 14);
		jstr(driver);
	}
}

static void
emit_link(const struct ifaddrs *ifa)
{
	const struct if_data *d = ifa->ifa_data;
	const struct sockaddr_dl *dl = (const struct sockaddr_dl *)(const void *)ifa->ifa_addr;
	char mac[24];
	const unsigned char *l = (const unsigned char *)LLADDR(dl);
	unsigned int i;

	if (dl->sdl_alen == 6) {
		snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x", l[0], l[1], l[2], l[3], l[4], l[5]);
		put(",\"mac\":", 7);
		jstr(mac);
	}
	putf(",\"type\":%u", (unsigned int)dl->sdl_type);
	if (d != NULL)
		putf(",\"mtu\":%lu,\"baudrate\":%ju,\"link\":%u,\"counters\":{\"in_packets\":%ju,\"in_bytes\":%ju,"
		    "\"in_errors\":%ju,\"in_drops\":%ju,\"out_packets\":%ju,\"out_bytes\":%ju,\"out_errors\":%ju,"
		    "\"out_drops\":%ju,\"collisions\":%ju}",
		    (unsigned long)d->ifi_mtu, (uintmax_t)d->ifi_baudrate, (unsigned int)d->ifi_link_state,
		    (uintmax_t)d->ifi_ipackets, (uintmax_t)d->ifi_ibytes, (uintmax_t)d->ifi_ierrors,
		    (uintmax_t)d->ifi_iqdrops, (uintmax_t)d->ifi_opackets, (uintmax_t)d->ifi_obytes,
		    (uintmax_t)d->ifi_oerrors, (uintmax_t)d->ifi_oqdrops, (uintmax_t)d->ifi_collisions);
	put(",\"flags\":[", 10);
	int any = 0;
	/* ifconfig(8) prints LOWER_UP when the link state is up; it is not a bit of ifa_flags. */
	unsigned int flags = ifa->ifa_flags |
	    ((d != NULL && d->ifi_link_state == LINK_STATE_UP) ? IFF_NETLINK_1 : 0);
	for (i = 0; i < nitems(if_flag_names); i++) {
		if (flags & if_flag_names[i].bit) {
			if (any)
				put(",", 1);
			any = 1;
			jstr(if_flag_names[i].name);
		}
	}
	put("]", 1);
}

static void
emit_address(const struct ifaddrs *ifa, int *count, int sock6)
{
	char text[INET6_ADDRSTRLEN];
	int prefix = -1;

	if (*count >= MAX_ADDRESSES)
		return;
	if (ifa->ifa_addr->sa_family == AF_INET) {
		const struct sockaddr_in *a = (const struct sockaddr_in *)(const void *)ifa->ifa_addr;
		if (inet_ntop(AF_INET, &a->sin_addr, text, sizeof(text)) == NULL)
			return;
		if (ifa->ifa_netmask != NULL)
			prefix = prefix_length((const unsigned char *)&((const struct sockaddr_in *)(const void *)
			    ifa->ifa_netmask)->sin_addr, 4);
	} else {
		struct in6_addr addr = ((const struct sockaddr_in6 *)(const void *)ifa->ifa_addr)->sin6_addr;
		if (IN6_IS_ADDR_LINKLOCAL(&addr)) {
			addr.s6_addr[2] = 0;
			addr.s6_addr[3] = 0;
		}
		if (inet_ntop(AF_INET6, &addr, text, sizeof(text)) == NULL)
			return;
		if (ifa->ifa_netmask != NULL)
			prefix = prefix_length((const unsigned char *)&((const struct sockaddr_in6 *)(const void *)
			    ifa->ifa_netmask)->sin6_addr, 16);
	}
	if (*count > 0)
		put(",", 1);
	(*count)++;
	put("{\"family\":", 10);
	jstr(ifa->ifa_addr->sa_family == AF_INET ? "inet" : "inet6");
	put(",\"address\":", 11);
	jstr(text);
	putf(",\"prefix\":%d", prefix);
	if (ifa->ifa_addr->sa_family == AF_INET) {
		if ((ifa->ifa_flags & IFF_BROADCAST) && ifa->ifa_broadaddr != NULL &&
		    ifa->ifa_broadaddr->sa_family == AF_INET) {
			const struct sockaddr_in *br = (const struct sockaddr_in *)(const void *)ifa->ifa_broadaddr;

			if (inet_ntop(AF_INET, &br->sin_addr, text, sizeof(text)) != NULL) {
				put(",\"broadcast\":", 13);
				jstr(text);
			}
		}
	} else
		emit_addr6_flags(sock6, ifa->ifa_name, ifa->ifa_addr);
	put("}", 1);
}

void
emit_interfaces(void)
{
	struct ifaddrs *all, *a, *b;
	int emitted = 0;

	int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	int sock6 = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (getifaddrs(&all) != 0)
		fail();
	put("[", 1);
	for (a = all; a != NULL; a = a->ifa_next) {
		int seen = 0, count = 0;

		if (a->ifa_addr == NULL || a->ifa_addr->sa_family != AF_LINK)
			continue;
		for (b = all; b != a; b = b->ifa_next)
			if (b->ifa_addr != NULL && b->ifa_addr->sa_family == AF_LINK &&
			    strcmp(b->ifa_name, a->ifa_name) == 0)
				seen = 1;
		if (seen)
			continue;
		if (emitted >= MAX_INTERFACES)
			break;
		if (emitted++ > 0)
			put(",", 1);
		put("{\"name\":", 8);
		jstr(a->ifa_name);
		emit_link(a);
		emit_identity(sock, a->ifa_name);
		if (sock >= 0) {
			emit_caps(sock, a->ifa_name);
			emit_media(sock, a->ifa_name);
			emit_groups(sock, a->ifa_name);
			emit_if_extras(sock, sock6, a->ifa_name,
			    ((const struct sockaddr_dl *)(const void *)a->ifa_addr)->sdl_type == IFT_ETHER);
		}
		put(",\"addresses\":[", 14);
		for (b = all; b != NULL; b = b->ifa_next)
			if (b->ifa_addr != NULL && strcmp(b->ifa_name, a->ifa_name) == 0 &&
			    (b->ifa_addr->sa_family == AF_INET || b->ifa_addr->sa_family == AF_INET6))
				emit_address(b, &count, sock6);
		put("]}", 2);
	}
	put("]", 1);
	freeifaddrs(all);
	if (sock >= 0)
		close(sock);
	if (sock6 >= 0)
		close(sock6);
}

