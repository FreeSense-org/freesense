# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 The FreeSense Project.

PROG=		freesense-sysinfo
SRCS=		main.c json.c sysctl.c facts.c network.c route.c route_nl.c process.c pf.c pf_info.c pf_states.c pf_rules.c pf_eth.c ifextra.c netdiag.c
MAN=
BINDIR?=	/usr/local/sbin
WARNS?=		6
CFLAGS+=	-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
LDFLAGS+=	-pie
LDADD+=		-lprocstat -lnv -lm

# The netlink helper headers are written for relaxed warning levels.
CFLAGS.route_nl.c+=	-Wno-macro-redefined -Wno-cast-qual -Wno-cast-align -Wno-missing-variable-declarations -Wno-missing-prototypes
CFLAGS.pf_states.c+=	-Wno-cast-qual -Wno-cast-align -Wno-missing-variable-declarations -Wno-missing-prototypes

CFLAGS.pf_rules.c+=	-Wno-cast-qual -Wno-cast-align -Wno-missing-variable-declarations -Wno-missing-prototypes

.include <bsd.prog.mk>
