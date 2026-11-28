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
#include <netinet/in.h>
#include <vm/vm_param.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "sysinfo.h"

#define MAX_MOUNTS	512
#define MAX_SWAP	64


int
sysctl_ulong(const char *name, unsigned long *v)
{
	size_t len = sizeof(*v);
	unsigned int small;

	if (sysctlbyname(name, v, &len, NULL, 0) == 0 && len == sizeof(*v))
		return 0;
	len = sizeof(small);
	if (sysctlbyname(name, &small, &len, NULL, 0) == 0 && len == sizeof(small)) {
		*v = small;
		return 0;
	}
	return -1;
}

void
emit_uptime(void)
{
	struct timeval boot;
	struct timespec up;
	size_t len = sizeof(boot);

	if (sysctlbyname("kern.boottime", &boot, &len, NULL, 0) != 0 ||
	    clock_gettime(CLOCK_UPTIME, &up) != 0)
		fail();
	putf("{\"boot\":%jd,\"seconds\":%jd}", (intmax_t)boot.tv_sec, (intmax_t)up.tv_sec);
}

void
emit_loadavg(void)
{
	double load[3];

	if (getloadavg(load, 3) != 3)
		fail();
	putf("{\"one\":%.2f,\"five\":%.2f,\"fifteen\":%.2f}", load[0], load[1], load[2]);
}

void
emit_memory(void)
{
	static const struct { const char *key, *name; } pages[] = {
		{"free", "vm.stats.vm.v_free_count"},
		{"inactive", "vm.stats.vm.v_inactive_count"},
		{"active", "vm.stats.vm.v_active_count"},
		{"laundry", "vm.stats.vm.v_laundry_count"},
		{"wired", "vm.stats.vm.v_wire_count"},
	};
	unsigned long physmem = 0, pagesize = 0, v;
	size_t i;
	int first = 1, swap_mib[CTL_MAXNAME];
	size_t swap_len = CTL_MAXNAME;
	struct xswdev xsw;
	unsigned int n = 0;
	uint64_t total = 0, used = 0;

	if (sysctl_ulong("hw.physmem", &physmem) != 0 || sysctl_ulong("hw.pagesize", &pagesize) != 0)
		fail();
	put("{", 1);
	jkey("physical", &first);
	putf("%lu", physmem);
	jkey("pagesize", &first);
	putf("%lu", pagesize);
	jkey("pages", &first);
	put("{", 1);
	for (i = 0; i < nitems(pages); i++) {
		if (sysctl_ulong(pages[i].name, &v) != 0)
			v = 0;
		if (i > 0)
			put(",", 1);
		jstr(pages[i].key);
		putf(":%lu", v);
	}
	put("}", 1);
	if (sysctlnametomib("vm.swap_info", swap_mib, &swap_len) == 0) {
		for (n = 0; n < MAX_SWAP; n++) {
			size_t xl = sizeof(xsw);
			swap_mib[swap_len] = (int)n;
			if (sysctl(swap_mib, (u_int)swap_len + 1, &xsw, &xl, NULL, 0) != 0 ||
			    xl != sizeof(xsw) || xsw.xsw_version != XSWDEV_VERSION)
				break;
			total += (uint64_t)xsw.xsw_nblks;
			used += (uint64_t)xsw.xsw_used;
		}
	}
	jkey("swap", &first);
	putf("{\"devices\":%u,\"pages\":%ju,\"used\":%ju}", n, (uintmax_t)total, (uintmax_t)used);
	put("}", 1);
}

void
emit_mounts(void)
{
	struct statfs *fs;
	int i, count = getmntinfo(&fs, MNT_NOWAIT);

	if (count < 0)
		fail();
	if (count > MAX_MOUNTS)
		count = MAX_MOUNTS;
	put("[", 1);
	for (i = 0; i < count; i++) {
		if (i > 0)
			put(",", 1);
		put("{\"device\":", 10);
		jstr(fs[i].f_mntfromname);
		put(",\"path\":", 8);
		jstr(fs[i].f_mntonname);
		put(",\"type\":", 8);
		jstr(fs[i].f_fstypename);
		putf(",\"blocksize\":%ju,\"blocks\":%ju,\"free\":%jd,\"available\":%jd,\"readonly\":%s}",
		    (uintmax_t)fs[i].f_bsize, (uintmax_t)fs[i].f_blocks, (intmax_t)fs[i].f_bfree,
		    (intmax_t)fs[i].f_bavail, (fs[i].f_flags & MNT_RDONLY) ? "true" : "false");
	}
	put("]", 1);
}

