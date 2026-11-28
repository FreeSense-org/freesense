# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 The FreeSense Project.

PROG=		freesense-daemon-exec
SRCS=		daemon-exec.c
MAN=
BINDIR?=	/usr/local/libexec
WARNS?=		6
CFLAGS+=	-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
LDFLAGS+=	-pie

.include <bsd.prog.mk>
