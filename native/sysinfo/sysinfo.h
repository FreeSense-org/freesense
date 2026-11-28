/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef FREESENSE_SYSINFO_H
#define FREESENSE_SYSINFO_H

#include <stddef.h>
#include <stdint.h>

#define OUTPUT_LIMIT	(4U * 1024U * 1024U)
#define NAME_LIMIT	64

void fail(void) __dead2;
void put(const char *s, size_t n);
void putf(const char *fmt, ...) __printflike(1, 2);
void jstr(const char *s);
void jkey(const char *key, int *first);
void output_flush(void);
size_t output_used(void);
void output_truncate(size_t n);

struct sockaddr;
void emit_if_extras(int sock, int sock6, const char *name, int ether);
void emit_addr6_flags(int sock6, const char *name, const struct sockaddr *sa);

int sysctl_ulong(const char *name, unsigned long *v);

void emit_sysctl(const char *name);
void emit_sysctl_tree(const char *prefix);
void emit_kenv(const char *name);
void emit_uptime(void);
void emit_loadavg(void);
void emit_memory(void);
void emit_mounts(void);
void emit_interfaces(void);
void emit_routes(const char *family, const char *fib);
int family_arg(const char *name);
void emit_neighbours(const char *family);
void emit_processes(void);
void emit_holders(const char *path);
void emit_pidfile(const char *path);
void emit_sockets(const char *family);
void emit_bpf(void);
void emit_wlan_stations(const char *name);
void emit_pf_status(void);
void emit_pf_states(const char *limit);
void emit_pf_tables(void);
void emit_pf_table(const char *name);
int open_pf(void);
void emit_pf_limits(void);
void emit_pf_timeouts(void);
void emit_pf_interfaces(const char *name);
void emit_pf_queues(void);
void emit_pf_rules(void);
void emit_pf_labels(void);
void emit_pf_sources(void);
void emit_pf_anchors(void);
void emit_pf_ethernet(void);

#endif
