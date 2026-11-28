/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 */
#include <sys/param.h>
#include <sys/resource.h>
#include <sys/stat.h>

#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "sysinfo.h"

#define ABI_VERSION	1


static void
limit(int resource, rlim_t value)
{
	struct rlimit rl = {value, value};

	if (setrlimit(resource, &rl) != 0)
		fail();
}

int
main(int argc, char **argv)
{
	extern char **environ;
	const char *query;

	environ = NULL;
	umask(077);
	closefrom(3);
	limit(RLIMIT_CPU, 10);
	limit(RLIMIT_CORE, 0);
	limit(RLIMIT_NOFILE, 64);
	if (argc < 2 || argc > 4)
		fail();
	query = argv[1];
	if (strcmp(query, "--version") == 0 && argc == 2) {
		printf("%d\n", ABI_VERSION);
		return 0;
	}
	if (strcmp(query, "sysctl") == 0 && argc == 3)
		emit_sysctl(argv[2]);
	else if (strcmp(query, "sysctl-tree") == 0 && argc == 3)
		emit_sysctl_tree(argv[2]);
	else if (strcmp(query, "kenv") == 0 && argc == 3)
		emit_kenv(argv[2]);
	else if (strcmp(query, "routes") == 0 && (argc == 3 || argc == 4))
		emit_routes(argv[2], argc == 4 ? argv[3] : NULL);
	else if (strcmp(query, "neighbours") == 0 && argc == 3)
		emit_neighbours(argv[2]);
	else if (strcmp(query, "holders") == 0 && argc == 3)
		emit_holders(argv[2]);
	else if (strcmp(query, "pidfile") == 0 && argc == 3)
		emit_pidfile(argv[2]);
	else if (strcmp(query, "pf-states") == 0 && (argc == 2 || argc == 3))
		emit_pf_states(argc == 3 ? argv[2] : NULL);
	else if (strcmp(query, "pf-table") == 0 && argc == 3)
		emit_pf_table(argv[2]);
	else if (strcmp(query, "pf-interfaces") == 0 && (argc == 2 || argc == 3))
		emit_pf_interfaces(argc == 3 ? argv[2] : NULL);
	else if (strcmp(query, "wlan-stations") == 0 && argc == 3)
		emit_wlan_stations(argv[2]);
	else if (strcmp(query, "sockets") == 0 && argc == 3)
		emit_sockets(argv[2]);
	else if (argc != 2)
		fail();
	else if (strcmp(query, "uptime") == 0)
		emit_uptime();
	else if (strcmp(query, "loadavg") == 0)
		emit_loadavg();
	else if (strcmp(query, "memory") == 0)
		emit_memory();
	else if (strcmp(query, "bpf") == 0)
		emit_bpf();
	else if (strcmp(query, "pf-status") == 0)
		emit_pf_status();
	else if (strcmp(query, "pf-tables") == 0)
		emit_pf_tables();
	else if (strcmp(query, "pf-limits") == 0)
		emit_pf_limits();
	else if (strcmp(query, "pf-timeouts") == 0)
		emit_pf_timeouts();
	else if (strcmp(query, "pf-rules") == 0)
		emit_pf_rules();
	else if (strcmp(query, "pf-labels") == 0)
		emit_pf_labels();
	else if (strcmp(query, "pf-sources") == 0)
		emit_pf_sources();
	else if (strcmp(query, "pf-queues") == 0)
		emit_pf_queues();
	else if (strcmp(query, "pf-anchors") == 0)
		emit_pf_anchors();
	else if (strcmp(query, "pf-ethernet") == 0)
		emit_pf_ethernet();
	else if (strcmp(query, "processes") == 0)
		emit_processes();
	else if (strcmp(query, "mounts") == 0)
		emit_mounts();
	else if (strcmp(query, "interfaces") == 0)
		emit_interfaces();
	else
		fail();
	output_flush();
	return 0;
}
