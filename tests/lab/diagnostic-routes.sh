#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
set -eu
[ "${1-}" = --diagnostic-routes-lab ] && [ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] || exit 64
umask 077
here=$(CDPATH='' cd "$(dirname "$0")" && pwd)
prefix=$(cd "$here/../../src/usr/local" && pwd)
work=$(mktemp -d /tmp/fs-ribread.XXXXXXXX)
name=fsribread_${work##*.}
created=no
cleanup() {
    if [ "$created" = yes ]; then jail -f /dev/null -r "$name" >/dev/null; fi
    rmdir "$work"
}
trap cleanup EXIT
jail -f /dev/null -c name="$name" path=/ persist vnet allow.raw_sockets
created=yes
jexec "$name" /usr/local/bin/php "$here/diagnostic-routes.php" "$prefix" --empty
jexec "$name" ifconfig lo0 127.0.0.1/8 up
device=$(jexec "$name" ifconfig tap create)
jexec "$name" ifconfig "$device" inet 192.0.2.1/24 up
jexec "$name" ifconfig "$device" inet6 -ifdisabled auto_linklocal
jexec "$name" ifconfig "$device" inet6 2001:db8:1::1/64 alias
jexec "$name" route -n add -inet default 192.0.2.254
jexec "$name" route -n add -inet6 default "fe80::ff%$device" -ifp "$device"
jexec "$name" route -n add -inet -net 203.0.113.0/27 192.0.2.2 -ifp "$device"
jexec "$name" route -n add -inet6 -net 2001:db8:99::/64 "fe80::2%$device" -ifp "$device"
jexec "$name" /usr/local/bin/php "$here/diagnostic-routes.php" "$prefix" "$device" 203.0.113.0/27 2001:db8:99::/64
jexec "$name" /usr/local/bin/php "$here/diagnostic-routes-http.php" "$prefix" "$device"
