#!/bin/sh
# shellcheck disable=SC2016,SC2034,SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Invoked by resolver.sh only after it has created the two isolated VNETs.
[ -n "$router" ] && [ -n "$peer" ] && [ -d "$work/settings" ] || exit 64
http() {
	jexec "$router" /usr/local/bin/php "$src/../tests/lab/registration-http.php" "$src" "$work" "$pair" "$@"
}
http initialize
jexec "$router" env FREESENSE_CONFIG_DIR="$work/settings" /bin/sh "$src/usr/local/sbin/freesense-web" 18119 >"$work/server.log" 2>&1 &
server=$!
for delay in $(jot 60); do
	jexec "$router" /usr/local/bin/php -r 'exit(@stream_socket_client("tcp://127.0.0.1:18119",$c,$e,.1)?0:1);' && break
	kill -0 "$server" || exit 1
	sleep .05
done
lookup() { jexec "$peer" drill -4 -I 192.0.2.2 "$@" @192.0.2.1; }
answer() { lookup "$1" A | grep -F "$2" | grep 'IN[[:space:]]*A'; }
absent() { lookup "$1" A | grep 'rcode: NXDOMAIN'; }
ptr() { lookup -t -x "$1" | grep -F "$2." | grep 'IN[[:space:]]*PTR'; }
http create
command_resolver apply
absent printer.system.test
answer manual.lab.test 192.0.2.99
http enable
# Saving a DHCP setting stages records without switching live Unbound policy.
absent printer.system.test
command_resolver apply
answer printer.system.test 192.0.2.100
ptr 192.0.2.100 printer.system.test
http move
answer printer.system.test 192.0.2.100
command_resolver apply
absent printer.system.test
lookup -x 192.0.2.100 | grep 'rcode: NXDOMAIN'
answer hall.floor.test 192.0.2.99
ptr 192.0.2.99 manual.lab.test
http exclude
command_resolver apply
absent hall.floor.test
http override
command_resolver apply
answer hall.floor.test 192.0.2.99
http collision
command_resolver apply
absent hall.floor.test
answer catalog.lab.test 192.0.2.98
answer catalog.lab.test 192.0.2.99
ptr 192.0.2.99 manual.lab.test
http delete
command_resolver apply
answer catalog.lab.test 192.0.2.98
lookup catalog.lab.test A >"$work/remaining"
if grep -Fq '192.0.2.99' "$work/remaining"; then exit 1; fi
absent hall.floor.test
answer manual.lab.test 192.0.2.99
ptr 192.0.2.99 manual.lab.test
command_resolver stop
kill -TERM "$server"
wait "$server" || true
echo "HTTP edits, staged reconciliation and real UDP A / TCP PTR / NXDOMAIN on the client link passed."
