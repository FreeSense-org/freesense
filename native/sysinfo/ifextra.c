/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * Per-interface details that need their own ioctl: vlan, lagg, wireless, SFP/QSFP module data, nd6
 * options and IPv6 address flags. Every function here is silent when the interface does not have the
 * feature: no output is produced and nothing fails.
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/ioctl.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_media.h>
#include <net/if_lagg.h>
#include <net/if_vlan_var.h>
#include <net80211/_ieee80211.h>
#include <net80211/ieee80211_ioctl.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>
#include <netinet6/nd6.h>

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "sysinfo.h"

#define PUTS(s)	put((s), sizeof(s) - 1)

/* ---------- vlan ---------- */

static int
emit_vlan(int sock, const char *name)
{
	struct ifreq ifr;
	struct vlanreq vreq;
	const char *proto = NULL;
	char other[16];

	memset(&ifr, 0, sizeof(ifr));
	memset(&vreq, 0, sizeof(vreq));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	ifr.ifr_data = (caddr_t)&vreq;
	if (ioctl(sock, SIOCGETVLAN, &ifr) != 0)
		return 0;
	vreq.vlr_parent[sizeof(vreq.vlr_parent) - 1] = '\0';
	if (vreq.vlr_tag == 0 && vreq.vlr_parent[0] == '\0')
		return 0;
	if (vreq.vlr_proto == ETHERTYPE_VLAN)
		proto = "802.1q";
	else if (vreq.vlr_proto == ETHERTYPE_QINQ)
		proto = "802.1ad";
	else if (vreq.vlr_proto != 0) {
		snprintf(other, sizeof(other), "0x%04x", (unsigned int)vreq.vlr_proto);
		proto = other;
	}
	PUTS(",\"vlan\":{\"tag\":");
	putf("%u,\"proto\":", (unsigned int)vreq.vlr_tag);
	if (proto != NULL)
		jstr(proto);
	else
		PUTS("null");
	memset(&ifr, 0, sizeof(ifr));
	strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
	PUTS(",\"pcp\":");
	if (ioctl(sock, SIOCGVLANPCP, &ifr) == 0)
		putf("%u", (unsigned int)ifr.ifr_vlan_pcp);
	else
		PUTS("null");
	PUTS(",\"parent\":");
	jstr(vreq.vlr_parent[0] != '\0' ? vreq.vlr_parent : "<none>");
	PUTS("}");
	return 1;
}

/* ---------- lagg ---------- */

static const char *const lagg_proto_names[] = {
	[LAGG_PROTO_NONE] = "none", [LAGG_PROTO_ROUNDROBIN] = "roundrobin", [LAGG_PROTO_FAILOVER] = "failover",
	[LAGG_PROTO_LOADBALANCE] = "loadbalance", [LAGG_PROTO_LACP] = "lacp", [LAGG_PROTO_BROADCAST] = "broadcast",
};

static const struct { unsigned int bit; const char *name; } lagg_port_flag_names[] = {
	{LAGG_PORT_MASTER, "MASTER"}, {LAGG_PORT_STACK, "STACK"}, {LAGG_PORT_ACTIVE, "ACTIVE"},
	{LAGG_PORT_COLLECTING, "COLLECTING"}, {LAGG_PORT_DISTRIBUTING, "DISTRIBUTING"},
};

static int
emit_lagg(int sock, const char *name)
{
	struct lagg_reqall ra;
	struct lagg_reqflags rf;
	struct lagg_reqport ports[LAGG_MAX_PORTS];
	int i, any = 0, n;
	size_t j;

	memset(&ra, 0, sizeof(ra));
	memset(ports, 0, sizeof(ports));
	strlcpy(ra.ra_ifname, name, sizeof(ra.ra_ifname));
	ra.ra_size = sizeof(ports);
	ra.ra_port = ports;
	if (ioctl(sock, SIOCGLAGG, &ra) != 0 || ra.ra_proto >= nitems(lagg_proto_names) ||
	    lagg_proto_names[ra.ra_proto] == NULL)
		return 0;
	PUTS(",\"lagg\":{\"proto\":");
	jstr(lagg_proto_names[ra.ra_proto]);
	memset(&rf, 0, sizeof(rf));
	strlcpy(rf.rf_ifname, name, sizeof(rf.rf_ifname));
	PUTS(",\"hash\":\"");
	if (ioctl(sock, SIOCGLAGGFLAGS, &rf) == 0) {
		if (rf.rf_flags & LAGG_F_HASHL2) {
			PUTS("l2");
			any = 1;
		}
		if (rf.rf_flags & LAGG_F_HASHL3) {
			put(any ? ",l3" : "l3", any ? 3U : 2U);
			any = 1;
		}
		if (rf.rf_flags & LAGG_F_HASHL4)
			put(any ? ",l4" : "l4", any ? 3 : 2);
	}
	PUTS("\",\"ports\":[");
	n = ra.ra_ports < 0 ? 0 : ra.ra_ports > LAGG_MAX_PORTS ? LAGG_MAX_PORTS : ra.ra_ports;
	for (i = 0; i < n; i++) {
		int flag_any = 0;

		ports[i].rp_portname[sizeof(ports[i].rp_portname) - 1] = '\0';
		if (i > 0)
			PUTS(",");
		PUTS("{\"name\":");
		jstr(ports[i].rp_portname);
		PUTS(",\"flags\":[");
		for (j = 0; j < nitems(lagg_port_flag_names); j++)
			if (ports[i].rp_flags & lagg_port_flag_names[j].bit) {
				if (flag_any)
					PUTS(",");
				flag_any = 1;
				jstr(lagg_port_flag_names[j].name);
			}
		PUTS("]}");
	}
	PUTS("]}");
	return 1;
}

/* ---------- wireless ---------- */

static int
is_wireless(int sock, const char *name)
{
	struct ifmediareq ifm;

	memset(&ifm, 0, sizeof(ifm));
	strlcpy(ifm.ifm_name, name, sizeof(ifm.ifm_name));
	return ioctl(sock, SIOCGIFMEDIA, &ifm) == 0 && IFM_TYPE(ifm.ifm_active) == IFM_IEEE80211;
}

static void
emit_wlan(int sock, const char *name)
{
	struct ieee80211req ireq;
	struct ieee80211_channel chan;
	char ssid[IEEE80211_NWID_LEN + 1];

	if (!is_wireless(sock, name))
		return;
	memset(&ireq, 0, sizeof(ireq));
	memset(ssid, 0, sizeof(ssid));
	strlcpy(ireq.i_name, name, sizeof(ireq.i_name));
	ireq.i_type = IEEE80211_IOC_SSID;
	ireq.i_val = 0;
	ireq.i_data = ssid;
	ireq.i_len = IEEE80211_NWID_LEN;
	if (ioctl(sock, SIOCG80211, &ireq) == 0 && ireq.i_len > 0 && ireq.i_len <= IEEE80211_NWID_LEN) {
		ssid[ireq.i_len] = '\0';
		PUTS(",\"ssid\":");
		jstr(ssid);
	}
	memset(&ireq, 0, sizeof(ireq));
	memset(&chan, 0, sizeof(chan));
	strlcpy(ireq.i_name, name, sizeof(ireq.i_name));
	ireq.i_type = IEEE80211_IOC_CURCHAN;
	ireq.i_data = &chan;
	ireq.i_len = sizeof(chan);
	if (ioctl(sock, SIOCG80211, &ireq) == 0 && chan.ic_freq != 0 && chan.ic_freq != 0xffff && chan.ic_ieee != 0)
		putf(",\"channel\":%u", (unsigned int)chan.ic_ieee);
}

/* ---------- SFP / QSFP module data (SFF-8472, SFF-8636) ---------- */

#define SFF_ID_SFP	0x03
#define SFF_ID_QSFP	0x0c
#define SFF_ID_QSFP_PLUS	0x0d
#define SFF_ID_QSFP28	0x11

static int
i2c_read(int sock, const char *name, uint8_t dev, unsigned int off, unsigned int len, uint8_t *out)
{
	unsigned int done = 0;

	if (off + len > 256)
		return -1;
	while (done < len) {
		struct ifreq ifr;
		struct ifi2creq req;
		unsigned int n = len - done > sizeof(req.data) ? (unsigned int)sizeof(req.data) : len - done;

		memset(&ifr, 0, sizeof(ifr));
		memset(&req, 0, sizeof(req));
		strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
		req.dev_addr = dev;
		req.offset = (uint8_t)(off + done);
		req.len = (uint8_t)n;
		ifr.ifr_data = (caddr_t)&req;
		if (ioctl(sock, SIOCGI2C, &ifr) != 0)
			return -1;
		memcpy(out + done, req.data, n);
		done += n;
	}
	return 0;
}

/* An ASCII field from the module, printable bytes only, trailing blanks removed. */
static void
text_field(char *dst, size_t dstlen, const uint8_t *src, size_t n)
{
	size_t i, len = 0;

	for (i = 0; i < n && len + 1 < dstlen; i++)
		dst[len++] = (src[i] >= 0x20 && src[i] < 0x7f) ? (char)src[i] : ' ';
	while (len > 0 && dst[len - 1] == ' ')
		len--;
	dst[len] = '\0';
}

static uint16_t
be16(const uint8_t *p)
{
	return (uint16_t)((p[0] << 8) | p[1]);
}

static void
put_dbm(unsigned int raw)
{
	if (raw == 0)
		PUTS("null");
	else
		putf("%.2f", 10.0 * log10((double)raw / 10000.0));
}

static const char *
sfp_compliance(int qsfp, const uint8_t *b)
{
	if (qsfp) {
		if (b[131] & 0x08)
			return "40GBASE-CR4";
		if (b[131] & 0x04)
			return "40GBASE-SR4";
		if (b[131] & 0x02)
			return "40GBASE-LR4";
		if (b[131] & 0x01)
			return "40G Active Cable";
		if (b[131] & 0x10)
			return "10GBASE-SR";
		if (b[131] & 0x20)
			return "10GBASE-LR";
		if (b[131] & 0x40)
			return "10GBASE-LRM";
		return NULL;
	}
	if (b[3] & 0x10)
		return "10GBASE-SR";
	if (b[3] & 0x20)
		return "10GBASE-LR";
	if (b[3] & 0x40)
		return "10GBASE-LRM";
	if (b[3] & 0x80)
		return "10GBASE-ER";
	if (b[6] & 0x01)
		return "1000BASE-SX";
	if (b[6] & 0x02)
		return "1000BASE-LX";
	if (b[6] & 0x04)
		return "1000BASE-CX";
	if (b[6] & 0x08)
		return "1000BASE-T";
	if (b[6] & 0x10)
		return "100BASE-LX";
	if (b[6] & 0x20)
		return "100BASE-FX";
	if (b[8] & 0x0c)
		return "Direct Attach";
	return NULL;
}

static void
emit_sfp(int sock, const char *name)
{
	uint8_t b[256], d[16];
	char vendor[17], part[17], serial[17], date[9], plugged[96];
	const char *idname, *compliance, *connector;
	unsigned int idcode, lanes, i;
	int qsfp, have_diag = 0;
	double temperature = 0, voltage = 0;
	unsigned int rx[4] = {0, 0, 0, 0}, bias[4] = {0, 0, 0, 0};

	memset(b, 0, sizeof(b));
	if (i2c_read(sock, name, 0xA0, 0, 1, b) != 0)
		return;
	idcode = b[0];
	if (idcode != SFF_ID_SFP && idcode != SFF_ID_QSFP && idcode != SFF_ID_QSFP_PLUS && idcode != SFF_ID_QSFP28)
		return;
	qsfp = idcode != SFF_ID_SFP;
	idname = idcode == SFF_ID_SFP ? "SFP/SFP+/SFP28" : idcode == SFF_ID_QSFP ? "QSFP" :
	    idcode == SFF_ID_QSFP_PLUS ? "QSFP+" : "QSFP28";
	if (qsfp) {
		if (i2c_read(sock, name, 0xA0, 128, 128, b + 128) != 0 || i2c_read(sock, name, 0xA0, 0, 128, b) != 0)
			return;
		text_field(vendor, sizeof(vendor), b + 148, 16);
		text_field(part, sizeof(part), b + 168, 16);
		text_field(serial, sizeof(serial), b + 196, 16);
		text_field(date, sizeof(date), b + 212, 6);
		connector = b[130] == 0x07 ? "LC" : b[130] == 0x0c ? "MPO" : b[130] == 0x23 ? "No separable connector" :
		    b[130] == 0x22 ? "RJ45" : NULL;
	} else {
		if (i2c_read(sock, name, 0xA0, 0, 96, b) != 0)
			return;
		text_field(vendor, sizeof(vendor), b + 20, 16);
		text_field(part, sizeof(part), b + 40, 16);
		text_field(serial, sizeof(serial), b + 68, 16);
		text_field(date, sizeof(date), b + 84, 6);
		connector = b[2] == 0x07 ? "LC" : b[2] == 0x22 ? "RJ45" : b[2] == 0x21 ? "Copper pigtail" :
		    b[2] == 0x0b ? "Optical pigtail" : NULL;
	}
	compliance = sfp_compliance(qsfp, b);
	snprintf(plugged, sizeof(plugged), "%s%s%s%s%s%s", idname, compliance != NULL ? " " : "",
	    compliance != NULL ? compliance : "", connector != NULL ? " (" : "", connector != NULL ? connector : "",
	    connector != NULL ? ")" : "");

	/* Diagnostics. SFF-8472 only when implemented, internally calibrated and no address change is required. */
	if (!qsfp) {
		uint8_t type = 0;

		if (i2c_read(sock, name, 0xA0, 92, 1, &type) == 0 && (type & 0x40) && (type & 0x20) && !(type & 0x04) &&
		    i2c_read(sock, name, 0xA2, 96, 10, d) == 0) {
			temperature = (double)(int16_t)be16(d) / 256.0;
			voltage = (double)be16(d + 2) / 10000.0;
			bias[0] = (unsigned int)be16(d + 4) * 2;
			rx[0] = be16(d + 8);
			have_diag = 1;
		}
		lanes = 1;
	} else {
		uint8_t lower[58];

		if (i2c_read(sock, name, 0xA0, 22, 36, lower + 22) == 0) {
			temperature = (double)(int16_t)be16(lower + 22) / 256.0;
			voltage = (double)be16(lower + 26) / 10000.0;
			for (i = 0; i < 4; i++) {
				rx[i] = be16(lower + 34 + 2 * i);
				bias[i] = (unsigned int)be16(lower + 42 + 2 * i) * 2;
			}
			have_diag = 1;
		}
		lanes = 4;
	}

	PUTS(",\"sfp\":{\"plugged\":");
	jstr(plugged);
	PUTS(",\"vendor\":");
	{
		char line[96];

		snprintf(line, sizeof(line), "%s PN: %s SN: %s DATE: %s", vendor, part, serial, date);
		jstr(line);
	}
	PUTS(",\"vendor_name\":");
	jstr(vendor);
	PUTS(",\"part\":");
	jstr(part);
	PUTS(",\"serial\":");
	jstr(serial);
	PUTS(",\"date\":");
	jstr(date);
	if (have_diag) {
		putf(",\"temperature\":%.2f,\"voltage\":%.2f,\"rx_power\":[", temperature, voltage);
		for (i = 0; i < lanes; i++) {
			if (i > 0)
				PUTS(",");
			put_dbm(rx[i]);
		}
		PUTS("],\"tx_bias\":[");
		for (i = 0; i < lanes; i++) {
			if (i > 0)
				PUTS(",");
			putf("%.2f", (double)bias[i] / 1000.0);
		}
		PUTS("]");
	}
	PUTS("}");
}

/* ---------- nd6 options and IPv6 address flags ---------- */

static const struct { unsigned int bit; const char *name; } nd6_names[] = {
	{ND6_IFF_PERFORMNUD, "PERFORMNUD"}, {ND6_IFF_ACCEPT_RTADV, "ACCEPT_RTADV"},
	{ND6_IFF_PREFER_SOURCE, "PREFER_SOURCE"}, {ND6_IFF_IFDISABLED, "IFDISABLED"},
	{ND6_IFF_DONT_SET_IFROUTE, "DONT_SET_IFROUTE"}, {ND6_IFF_AUTO_LINKLOCAL, "AUTO_LINKLOCAL"},
	{ND6_IFF_NO_RADR, "NO_RADR"}, {ND6_IFF_NO_PREFER_IFACE, "NO_PREFER_IFACE"},
	{ND6_IFF_NO_DAD, "NO_DAD"}, {ND6_IFF_STABLEADDR, "STABLEADDR"},
};

static void
emit_nd6(int sock6, const char *name)
{
	struct in6_ndireq nd;
	size_t i;
	int any = 0;

	memset(&nd, 0, sizeof(nd));
	strlcpy(nd.ifname, name, sizeof(nd.ifname));
	if (ioctl(sock6, SIOCGIFINFO_IN6, &nd) != 0)
		return;
	PUTS(",\"nd6_options\":[");
	for (i = 0; i < nitems(nd6_names); i++)
		if (nd.ndi.flags & nd6_names[i].bit) {
			if (any)
				PUTS(",");
			any = 1;
			jstr(nd6_names[i].name);
		}
	PUTS("]");
}

static const struct { unsigned int bit; const char *name; } addr6_names[] = {
	{IN6_IFF_ANYCAST, "anycast"}, {IN6_IFF_TENTATIVE, "tentative"}, {IN6_IFF_DUPLICATED, "duplicated"},
	{IN6_IFF_DETACHED, "detached"}, {IN6_IFF_DEPRECATED, "deprecated"}, {IN6_IFF_AUTOCONF, "autoconf"},
	{IN6_IFF_TEMPORARY, "temporary"}, {IN6_IFF_PREFER_SOURCE, "prefer_source"}, {IN6_IFF_NODAD, "nodad"},
};

void
emit_addr6_flags(int sock6, const char *name, const struct sockaddr *sa)
{
	struct in6_ifreq ifr;
	size_t i;
	int any = 0;
	unsigned int flags = 0;

	if (sock6 >= 0 && sa->sa_len <= sizeof(ifr.ifr_ifru.ifru_addr)) {
		memset(&ifr, 0, sizeof(ifr));
		strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
		memcpy(&ifr.ifr_ifru.ifru_addr, sa, sa->sa_len);
		if (ioctl(sock6, SIOCGIFAFLAG_IN6, &ifr) == 0)
			flags = (unsigned int)ifr.ifr_ifru.ifru_flags6;
	}
	PUTS(",\"flags\":[");
	for (i = 0; i < nitems(addr6_names); i++)
		if (flags & addr6_names[i].bit) {
			if (any)
				PUTS(",");
			any = 1;
			jstr(addr6_names[i].name);
		}
	PUTS("]");
}

/* Appended inside the interface object, after groups. Each part is omitted when it does not apply. */
void
emit_if_extras(int sock, int sock6, const char *name, int ether)
{
	int virt = 0;

	virt |= emit_vlan(sock, name);
	virt |= emit_lagg(sock, name);
	emit_wlan(sock, name);
	if (ether && !virt)
		emit_sfp(sock, name);
	if (sock6 >= 0)
		emit_nd6(sock6, name);
}
