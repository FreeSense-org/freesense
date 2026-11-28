#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Native ARP, NDP and socket checks. Everything that changes runs in two disposable vnet jails joined by an epair;
# the host's own tables and interfaces are only read.
set -eu
[ "${1-}" = --neighbors-lab ] && [ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] || exit 64
umask 077
here=$(CDPATH='' cd "$(dirname "$0")" && pwd)
prefix=$(cd "$here/../../src/usr/local" && pwd)
php=/usr/local/bin/php
a=fsnbrA_$$
b=fsnbrB_$$
pair=
cleanup() {
    jail -f /dev/null -r "$a" >/dev/null 2>&1 || true
    jail -f /dev/null -r "$b" >/dev/null 2>&1 || true
    # The interfaces return to the host as their jails go away; wait for them before destroying the pair.
    if [ -n "$pair" ]; then
        for _ in 1 2 3 4 5 6 7 8 9 10; do
            ifconfig "${pair}a" destroy >/dev/null 2>&1 && break
            ifconfig "${pair}b" destroy >/dev/null 2>&1 && break
            sleep 1
        done
    fi
}
trap cleanup EXIT
echo "== host (read-only)"
"$php" "$here/neighbors.php" "$prefix" host
echo "== disposable jails"
jail -f /dev/null -c name="$a" path=/ persist vnet allow.raw_sockets
jail -f /dev/null -c name="$b" path=/ persist vnet allow.raw_sockets
pair=$(ifconfig epair create)
pair=${pair%a}
ifconfig "${pair}a" vnet "$a"
ifconfig "${pair}b" vnet "$b"
for j in "$a" "$b"; do jexec "$j" ifconfig lo0 127.0.0.1/8 up; jexec "$j" ifconfig lo0 inet6 ::1 prefixlen 128; done
jexec "$a" ifconfig "${pair}a" inet 192.0.2.1/24 up
jexec "$b" ifconfig "${pair}b" inet 192.0.2.2/24 up
jexec "$a" ifconfig "${pair}a" inet6 -ifdisabled auto_linklocal
jexec "$b" ifconfig "${pair}b" inet6 -ifdisabled auto_linklocal
jexec "$a" ifconfig "${pair}a" inet6 2001:db8:1::1/64 alias
jexec "$b" ifconfig "${pair}b" inet6 2001:db8:1::2/64 alias
sleep 2
jexec "$a" arp -s 192.0.2.50 02:00:00:00:00:50
jexec "$a" ndp -s 2001:db8:1::50 02:00:00:00:00:60
jexec "$a" ping -c 1 -t 2 192.0.2.2 >/dev/null
jexec "$a" ping -6 -c 1 2001:db8:1::2 >/dev/null
jexec "$a" ping -c 1 -t 1 192.0.2.77 >/dev/null 2>&1 || true
peerll=$(jexec "$b" ifconfig "${pair}b" inet6 | awk '/inet6 fe80/ { split($2, part, "%"); print part[1]; exit }')
jexec "$a" ping -6 -c 1 "${peerll}%${pair}a" >/dev/null
sleep 1
echo "-- kernel view in the test jail"
jexec "$a" arp -an
jexec "$a" ndp -an
jexec "$a" "$php" "$here/neighbors.php" "$prefix" jail "${pair}a" 192.0.2.2 2001:db8:1::2 192.0.2.50 2001:db8:1::50 "${peerll}%${pair}a"
