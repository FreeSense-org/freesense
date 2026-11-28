/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 */
/*
 * Two diagnostics that replace parsing of `netstat -B` and `ifconfig <wlan> list sta`:
 *
 *   bpf                   open BPF descriptors from the net.bpf.stats sysctl.
 *   wlan-stations <if>    associated stations from IEEE80211_IOC_STA_INFO.
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <net/if.h>
#include <net/bpf.h>
#include <net/bpfdesc.h>
#include <net80211/_ieee80211.h>
#include <net80211/ieee80211.h>
#include <net80211/ieee80211_ioctl.h>

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sysinfo.h"

#define MAX_BPF		4096
#define MAX_STATIONS	1024
#define STA_BUFFER	(24U * 1024U)

/* ---------- bpf ---------- */

/* Command name of a pid; empty when the process is gone. */
static void
proc_comm(pid_t pid, char *comm, size_t size)
{
	int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)pid};
	struct kinfo_proc kp;
	size_t len = sizeof(kp);

	comm[0] = '\0';
	if (pid <= 0 || sysctl(mib, 4, &kp, &len, NULL, 0) != 0 || len != sizeof(kp) ||
	    kp.ki_structsize != (int)sizeof(kp) || kp.ki_pid != pid)
		return;
	kp.ki_comm[sizeof(kp.ki_comm) - 1] = '\0';
	strlcpy(comm, kp.ki_comm, size);
}

/* The seven flag letters `netstat -B` prints. */
static void
bpf_flags(const struct xbpf_d *xbd, char *flags)
{
	flags[0] = xbd->bd_promisc ? 'p' : '-';
	flags[1] = xbd->bd_immediate ? 'i' : '-';
	flags[2] = xbd->bd_hdrcmplt ? '-' : 'f';
	flags[3] = xbd->bd_direction == BPF_D_IN ? '-' : (xbd->bd_direction == BPF_D_OUT ? 'o' : 's');
	flags[4] = xbd->bd_feedback ? 'b' : '-';
	flags[5] = xbd->bd_async ? 'a' : '-';
	flags[6] = xbd->bd_locked ? 'l' : '-';
	flags[7] = '\0';
}

void
emit_bpf(void)
{
	unsigned char *buf = NULL;
	size_t len = 0, off, cap, rows = 0;
	int attempt;

	for (attempt = 0; attempt < 4; attempt++) {
		if (sysctlbyname("net.bpf.stats", NULL, &len, NULL, 0) != 0)
			fail();
		if (len > MAX_BPF * sizeof(struct xbpf_d))
			len = MAX_BPF * sizeof(struct xbpf_d);
		cap = len + 8 * sizeof(struct xbpf_d);
		free(buf);
		buf = malloc(cap);
		if (buf == NULL)
			fail();
		len = cap;
		if (sysctlbyname("net.bpf.stats", buf, &len, NULL, 0) == 0)
			break;
		len = 0;
	}
	if (attempt == 4)
		fail();
	put("[", 1);
	for (off = 0; off + sizeof(unsigned int) <= len && rows < MAX_BPF;) {
		struct xbpf_d xbd;
		char flags[8], iface[IFNAMSIZ + 1], comm[COMMLEN + 1];

		memcpy(&xbd.bd_structsize, buf + off, sizeof(xbd.bd_structsize));
		/* A size that is not ours means the layout differs: stop, as netstat would refuse. */
		if (xbd.bd_structsize != sizeof(xbd) || off + sizeof(xbd) > len)
			break;
		memcpy(&xbd, buf + off, sizeof(xbd));
		off += sizeof(xbd);
		bpf_flags(&xbd, flags);
		memcpy(iface, xbd.bd_ifname, IFNAMSIZ);
		iface[IFNAMSIZ] = '\0';
		proc_comm(xbd.bd_pid, comm, sizeof(comm));
		if (rows > 0)
			put(",", 1);
		putf("{\"pid\":%jd,\"interface\":", (intmax_t)xbd.bd_pid);
		jstr(iface);
		put(",\"flags\":", 9);
		jstr(flags);
		putf(",\"received\":%ju,\"dropped\":%ju,\"matched\":%ju,\"slen\":%d,\"hlen\":%d,\"command\":",
		    (uintmax_t)xbd.bd_rcount, (uintmax_t)xbd.bd_dcount, (uintmax_t)xbd.bd_fcount,
		    xbd.bd_slen, xbd.bd_hlen);
		jstr(comm);
		put("}", 1);
		rows++;
	}
	put("]", 1);
	free(buf);
}

/* ---------- wlan stations ---------- */

static int
ifname_ok(const char *name)
{
	size_t i, len = strlen(name);

	if (len == 0 || len > 15 || !islower((unsigned char)name[0]))
		return 0;
	for (i = 1; i < len; i++) {
		unsigned char c = (unsigned char)name[i];
		if (!(islower(c) || isdigit(c) || c == '_' || c == '.'))
			return 0;
	}
	return 1;
}

/* Channel number from a frequency, as ieee80211_mhz2ieee(3) does for the common bands. */
static int
mhz_to_channel(unsigned int mhz)
{
	if (mhz == 2484)
		return 14;
	if (mhz >= 2412 && mhz < 2484)
		return (int)(mhz - 2407) / 5;
	if (mhz >= 4900 && mhz < 5000)
		return (int)(mhz - 4000) / 5;
	if (mhz >= 5000 && mhz < 5955)
		return (int)(mhz - 5000) / 5;
	if (mhz >= 5955 && mhz <= 7115)
		return (int)(mhz - 5950) / 5;
	return 0;
}

/* Capability letters, in the order of ifconfig(8). */
static void
sta_caps(unsigned int capinfo, char *out)
{
	static const struct { unsigned int bit; char letter; } caps[] = {
		{IEEE80211_CAPINFO_ESS, 'E'}, {IEEE80211_CAPINFO_IBSS, 'I'},
		{IEEE80211_CAPINFO_CF_POLLABLE, 'c'}, {IEEE80211_CAPINFO_CF_POLLREQ, 'C'},
		{IEEE80211_CAPINFO_PRIVACY, 'P'}, {IEEE80211_CAPINFO_SHORT_PREAMBLE, 'S'},
		{IEEE80211_CAPINFO_PBCC, 'B'}, {IEEE80211_CAPINFO_CHNL_AGILITY, 'A'},
		{IEEE80211_CAPINFO_SHORT_SLOTTIME, 's'}, {IEEE80211_CAPINFO_RSN, 'R'},
		{IEEE80211_CAPINFO_DSSSOFDM, 'D'},
	};
	size_t i, n = 0;

	for (i = 0; i < nitems(caps); i++)
		if (capinfo & caps[i].bit)
			out[n++] = caps[i].letter;
	out[n] = '\0';
}

/* Station state letters: authorized, QoS, ERP, power save, HT, WPS, TSN, VHT. */
static void
sta_flags(unsigned int state, char *out)
{
	static const struct { unsigned int bit; char letter; } flags[] = {
		{0x000001, 'A'}, {0x000002, 'Q'}, {0x000004, 'E'}, {0x000010, 'P'},
		{0x000040, 'H'}, {0x000100, 'W'}, {0x000200, 'T'}, {0x100000, 'V'},
	};
	size_t i, n = 0;

	for (i = 0; i < nitems(flags); i++)
		if (state & flags[i].bit)
			out[n++] = flags[i].letter;
	out[n] = '\0';
}

/*
 * Silent failure (exit 1) when the interface is not a wireless one or the ioctl is refused. Not exercised
 * on the builder VM, which has no wireless device: coded against net80211/ieee80211_ioctl.h.
 */
void
emit_wlan_stations(const char *name)
{
	static union {
		struct ieee80211req_sta_req req;
		unsigned char buf[STA_BUFFER];
	} u __attribute__((aligned(8)));
	struct ieee80211req ireq;
	size_t len, off, rows = 0;
	int sock;

	if (!ifname_ok(name))
		fail();
	sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (sock < 0)
		fail();
	memset(&ireq, 0, sizeof(ireq));
	memset(&u, 0, sizeof(u));
	strlcpy(ireq.i_name, name, sizeof(ireq.i_name));
	ireq.i_type = IEEE80211_IOC_STA_INFO;
	memset(u.req.is_u.macaddr, 0xff, IEEE80211_ADDR_LEN);
	ireq.i_data = &u;
	ireq.i_len = sizeof(u);
	if (ioctl(sock, SIOCG80211, &ireq) != 0) {
		close(sock);
		fail();
	}
	close(sock);
	if (ireq.i_len < 0 || (size_t)ireq.i_len > sizeof(u))
		fail();
	len = (size_t)ireq.i_len;
	if (len < offsetof(struct ieee80211req_sta_req, info))
		len = offsetof(struct ieee80211req_sta_req, info);
	put("[", 1);
	for (off = offsetof(struct ieee80211req_sta_req, info);
	    off + sizeof(struct ieee80211req_sta_info) <= len && rows < MAX_STATIONS;) {
		struct ieee80211req_sta_info si;
		char caps[16], flags[16];
		unsigned int rate;

		memcpy(&si, u.buf + off, sizeof(si));
		if (si.isi_len < sizeof(si) || si.isi_len % 4 != 0 || off + si.isi_len > len)
			break;
		off += si.isi_len;
		sta_caps(si.isi_capinfo, caps);
		sta_flags(si.isi_state, flags);
		rate = si.isi_txmbps != 0 ? si.isi_txmbps / 2U :
		    (si.isi_txrate < IEEE80211_RATE_MAXSIZE ?
		    (si.isi_rates[si.isi_txrate] & IEEE80211_RATE_VAL) / 2U : 0U);
		if (rows > 0)
			put(",", 1);
		putf("{\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\",\"aid\":%u,\"channel\":%d,\"rate\":%u,"
		    "\"rssi\":%.1f,\"idle\":%u,\"txseq\":%u,\"rxseq\":%u,\"caps\":",
		    si.isi_macaddr[0], si.isi_macaddr[1], si.isi_macaddr[2], si.isi_macaddr[3],
		    si.isi_macaddr[4], si.isi_macaddr[5], (unsigned int)(si.isi_associd & 0x3fff),
		    mhz_to_channel(si.isi_freq), rate, (double)si.isi_rssi / 2.0, (unsigned int)si.isi_inact,
		    (unsigned int)si.isi_txseqs[0], (unsigned int)si.isi_rxseqs[0]);
		jstr(caps);
		put(",\"flags\":", 9);
		jstr(flags);
		put("}", 1);
		rows++;
	}
	put("]", 1);
}
