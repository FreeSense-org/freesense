/*
 * Copyright (c) 2026 The FreeSense Project.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Processes, open files, pidfile owners and sockets through libprocstat and flock(2).
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/file.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <sys/user.h>
#include <netinet/in.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libprocstat.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sysinfo.h"

#define MAX_PROCESSES	8192
#define MAX_ARGS	64
#define ARG_BYTES	256
#define ARGV_BYTES	2048
#define MAX_SOCKETS	65536
#define MAX_HOLDERS	256

static struct procstat *
open_procstat(void)
{
	struct procstat *ps = procstat_open_sysctl();

	if (ps == NULL)
		fail();
	return ps;
}

static const char *
user_name(uid_t uid, char *buf, size_t size)
{
	const struct passwd *pw = getpwuid(uid);

	if (pw != NULL && pw->pw_name != NULL)
		snprintf(buf, size, "%s", pw->pw_name);
	else
		snprintf(buf, size, "%u", (unsigned int)uid);
	return buf;
}

static char
state_letter(int stat)
{
	switch (stat) {
	case SIDL: return 'I';
	case SRUN: return 'R';
	case SSLEEP: return 'S';
	case SSTOP: return 'T';
	case SZOMB: return 'Z';
	case SWAIT: return 'W';
	case SLOCK: return 'L';
	default: return '?';
	}
}

static void
emit_args(struct procstat *ps, struct kinfo_proc *kp)
{
	char **argv;
	int i, any = 0;

	put("[", 1);
	if (kp->ki_stat != SZOMB && !(kp->ki_flag & P_SYSTEM) &&
	    (argv = procstat_getargv(ps, kp, ARGV_BYTES)) != NULL) {
		for (i = 0; argv[i] != NULL && i < MAX_ARGS; i++) {
			char arg[ARG_BYTES];

			snprintf(arg, sizeof(arg), "%s", argv[i]);
			if (any)
				put(",", 1);
			any = 1;
			jstr(arg);
		}
		procstat_freeargv(ps);
	}
	put("]", 1);
}

void
emit_processes(void)
{
	struct procstat *ps = open_procstat();
	unsigned int count = 0, i;
	struct kinfo_proc *kp = procstat_getprocs(ps, KERN_PROC_PROC, 0, &count);

	if (kp == NULL)
		fail();
	if (count > MAX_PROCESSES)
		count = MAX_PROCESSES;
	put("[", 1);
	for (i = 0; i < count; i++) {
		char name[64], rname[64], path[PATH_MAX], state[2] = {state_letter(kp[i].ki_stat), '\0'};
		int first = 1;

		path[0] = '\0';
		if (kp[i].ki_stat != SZOMB && !(kp[i].ki_flag & P_SYSTEM) &&
		    procstat_getpathname(ps, &kp[i], path, sizeof(path)) != 0)
			path[0] = '\0';
		if (i > 0)
			put(",", 1);
		put("{", 1);
		jkey("pid", &first);
		putf("%d", (int)kp[i].ki_pid);
		jkey("ppid", &first);
		putf("%d", (int)kp[i].ki_ppid);
		jkey("uid", &first);
		putf("%u", (unsigned int)kp[i].ki_uid);
		jkey("user", &first);
		jstr(user_name(kp[i].ki_uid, name, sizeof(name)));
		jkey("ruid", &first);
		putf("%u", (unsigned int)kp[i].ki_ruid);
		jkey("real_user", &first);
		jstr(user_name(kp[i].ki_ruid, rname, sizeof(rname)));
		jkey("jid", &first);
		putf("%d", (int)kp[i].ki_jid);
		jkey("state", &first);
		jstr(state);
		jkey("comm", &first);
		jstr(kp[i].ki_comm);
		jkey("path", &first);
		jstr(path);
		jkey("start", &first);
		putf("%jd", (intmax_t)kp[i].ki_start.tv_sec);
		jkey("args", &first);
		emit_args(ps, &kp[i]);
		put("}", 1);
	}
	put("]", 1);
	procstat_freeprocs(ps, kp);
	procstat_close(ps);
}

/* A path argument is absolute, below a few fixed roots, and free of dot segments. */
static int
safe_path(const char *path, const char *const *roots, size_t nroots)
{
	size_t i, len = strlen(path);

	if (len < 2 || len > 200)
		return 0;
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)path[i];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		    c == '/' || c == '.' || c == '_' || c == '-'))
			return 0;
	}
	if (strstr(path, "..") != NULL || strstr(path, "//") != NULL || path[len - 1] == '/')
		return 0;
	for (i = 0; i < nroots; i++)
		if (strncmp(path, roots[i], strlen(roots[i])) == 0)
			return 1;
	return 0;
}

void
emit_holders(const char *path)
{
	static const char *const roots[] = {"/var/", "/tmp/"};
	struct procstat *ps;
	struct kinfo_proc *kp;
	struct stat sb;
	unsigned int count = 0, i;
	int emitted = 0;

	if (!safe_path(path, roots, nitems(roots)) || stat(path, &sb) != 0)
		fail();
	ps = open_procstat();
	kp = procstat_getprocs(ps, KERN_PROC_PROC, 0, &count);
	if (kp == NULL)
		fail();
	if (count > MAX_PROCESSES)
		count = MAX_PROCESSES;
	put("[", 1);
	for (i = 0; i < count && emitted < MAX_HOLDERS; i++) {
		struct filestat_list *files;
		struct filestat *fst;

		if (kp[i].ki_stat == SZOMB || (kp[i].ki_flag & P_SYSTEM))
			continue;
		files = procstat_getfiles(ps, &kp[i], 0);
		if (files == NULL)
			continue;
		STAILQ_FOREACH(fst, files, next) {
			struct vnstat vn;
			char errbuf[_POSIX2_LINE_MAX], mode[8], owner[64];
			size_t m = 0;

			if (fst->fs_type != PS_FST_TYPE_VNODE ||
			    procstat_get_vnode_info(ps, fst, &vn, errbuf) != 0)
				continue;
			if (vn.vn_fileid != (uint64_t)sb.st_ino || vn.vn_fsid != (uint64_t)sb.st_dev)
				continue;
			if (emitted++ > 0)
				put(",", 1);
			if (fst->fs_fflags & PS_FST_FFLAG_READ)
				mode[m++] = 'r';
			if (fst->fs_fflags & PS_FST_FFLAG_WRITE)
				mode[m++] = 'w';
			if (fst->fs_fflags & PS_FST_FFLAG_APPEND)
				mode[m++] = 'a';
			mode[m] = '\0';
			putf("{\"pid\":%d,\"fd\":%d,\"comm\":", (int)kp[i].ki_pid, fst->fs_fd);
			jstr(kp[i].ki_comm);
			put(",\"user\":", 8);
			jstr(user_name(kp[i].ki_uid, owner, sizeof(owner)));
			put(",\"flags\":", 9);
			jstr(mode);
			put("}", 1);
			if (emitted >= MAX_HOLDERS)
				break;
		}
		procstat_freefiles(ps, files);
	}
	put("]", 1);
	procstat_freeprocs(ps, kp);
	procstat_close(ps);
}

void
emit_pidfile(const char *path)
{
	static const char *const roots[] = {"/var/run/"};
	char text[32];
	struct stat sb;
	ssize_t n;
	int fd, locked = 0, first = 1;
	long pid;
	char *end;

	if (!safe_path(path, roots, nitems(roots)))
		fail();
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) {
		if (errno == ENOENT) {
			put("{\"exists\":false}", 16);
			return;
		}
		fail();
	}
	if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size > 16)
		fail();
	n = read(fd, text, sizeof(text) - 1);
	if (n <= 0)
		fail();
	text[n] = '\0';
	pid = strtol(text, &end, 10);
	if (end == text || (*end != '\n' && *end != '\0') || pid <= 0 || pid > 99999)
		fail();
	/* A running daemon holds an exclusive lock on its pidfile; a stale file can be locked. */
	if (flock(fd, LOCK_SH | LOCK_NB) == 0)
		flock(fd, LOCK_UN);
	else if (errno == EWOULDBLOCK)
		locked = 1;
	else
		fail();
	close(fd);
	put("{", 1);
	jkey("exists", &first);
	put("true", 4);
	jkey("pid", &first);
	putf("%ld", pid);
	jkey("locked", &first);
	put(locked ? "true" : "false", locked ? 4 : 5);
	jkey("uid", &first);
	putf("%u", (unsigned int)sb.st_uid);
	put("}", 1);
}

static void
endpoint(const struct sockaddr_storage *ss, int family)
{
	char text[INET6_ADDRSTRLEN];
	int port = 0, first = 1;

	text[0] = '\0';
	if (family == AF_INET) {
		const struct sockaddr_in *a = (const struct sockaddr_in *)(const void *)ss;

		port = ntohs(a->sin_port);
		if (a->sin_addr.s_addr != INADDR_ANY)
			inet_ntop(AF_INET, &a->sin_addr, text, sizeof(text));
	} else if (family == AF_INET6) {
		struct in6_addr addr = ((const struct sockaddr_in6 *)(const void *)ss)->sin6_addr;

		port = ntohs(((const struct sockaddr_in6 *)(const void *)ss)->sin6_port);
		if (IN6_IS_ADDR_LINKLOCAL(&addr)) {
			addr.s6_addr[2] = 0;
			addr.s6_addr[3] = 0;
		}
		if (!IN6_IS_ADDR_UNSPECIFIED(&addr))
			inet_ntop(AF_INET6, &addr, text, sizeof(text));
	}
	put("{", 1);
	jkey("address", &first);
	jstr(text);
	jkey("port", &first);
	putf("%d", port);
	put("}", 1);
}

void
emit_sockets(const char *family_name)
{
	int family;
	struct procstat *ps;
	struct kinfo_proc *kp;
	unsigned int count = 0, i;
	int emitted = 0;

	if (strcmp(family_name, "inet") == 0)
		family = AF_INET;
	else if (strcmp(family_name, "inet6") == 0)
		family = AF_INET6;
	else if (strcmp(family_name, "unix") == 0)
		family = AF_LOCAL;
	else
		fail();
	ps = open_procstat();
	kp = procstat_getprocs(ps, KERN_PROC_PROC, 0, &count);
	if (kp == NULL)
		fail();
	if (count > MAX_PROCESSES)
		count = MAX_PROCESSES;
	put("[", 1);
	for (i = 0; i < count && emitted < MAX_SOCKETS; i++) {
		struct filestat_list *files;
		struct filestat *fst;
		char name[64];

		if (kp[i].ki_stat == SZOMB || (kp[i].ki_flag & P_SYSTEM))
			continue;
		files = procstat_getfiles(ps, &kp[i], 0);
		if (files == NULL)
			continue;
		STAILQ_FOREACH(fst, files, next) {
			struct sockstat sock;
			char errbuf[_POSIX2_LINE_MAX];
			int first = 1;

			if (fst->fs_type != PS_FST_TYPE_SOCKET ||
			    procstat_get_socket_info(ps, fst, &sock, errbuf) != 0 || sock.dom_family != family)
				continue;
			if (family != AF_LOCAL && sock.proto != IPPROTO_TCP && sock.proto != IPPROTO_UDP)
				continue;
			if (emitted++ > 0)
				put(",", 1);
			put("{", 1);
			jkey("user", &first);
			jstr(user_name(kp[i].ki_uid, name, sizeof(name)));
			jkey("command", &first);
			jstr(kp[i].ki_comm);
			jkey("pid", &first);
			putf("%d", (int)kp[i].ki_pid);
			jkey("fd", &first);
			putf("%d", fst->fs_fd);
			jkey("proto", &first);
			jstr(family == AF_LOCAL ? (sock.type == SOCK_STREAM ? "stream" : "dgram") :
			    sock.proto == IPPROTO_TCP ? (family == AF_INET ? "tcp4" : "tcp6") :
			    (family == AF_INET ? "udp4" : "udp6"));
			if (family == AF_LOCAL) {
				const struct sockaddr_un *un = (const struct sockaddr_un *)(const void *)&sock.sa_local;
				char path[sizeof(un->sun_path) + 1];
				size_t len = un->sun_len > offsetof(struct sockaddr_un, sun_path) ?
				    un->sun_len - offsetof(struct sockaddr_un, sun_path) : 0;

				if (len > sizeof(un->sun_path))
					len = sizeof(un->sun_path);
				memcpy(path, un->sun_path, len);
				path[len] = '\0';
				jkey("local", &first);
				jstr(path);
				jkey("connected", &first);
				put(sock.unp_conn != 0 ? "true" : "false", sock.unp_conn != 0 ? 4 : 5);
			} else {
				const struct sockaddr_in *peer = (const struct sockaddr_in *)(const void *)&sock.sa_peer;
				const struct sockaddr_in6 *peer6 = (const struct sockaddr_in6 *)(const void *)&sock.sa_peer;
				int listening = family == AF_INET ? peer->sin_port == 0 : peer6->sin6_port == 0;

				jkey("local", &first);
				endpoint(&sock.sa_local, family);
				jkey("foreign", &first);
				endpoint(&sock.sa_peer, family);
				jkey("listening", &first);
				put(listening ? "true" : "false", listening ? 4 : 5);
			}
			put("}", 1);
		}
		procstat_freefiles(ps, files);
	}
	put("]", 1);
	procstat_freeprocs(ps, kp);
	procstat_close(ps);
}
