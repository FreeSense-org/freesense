#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Native DHCP/DHCPv6 relay acceptance in disposable VNET jails on a FreeBSD lab host (root, if_epair, isc-dhcp44-relay installed).
#   sh tests/lab/dhcp-relay-vnet.sh /path/to/php /path/to/component [kea-prefix]
# Topology: client jail -- (lan) router jail running `freesense-dhcp-relay apply` -- (opt1) server jail.
# Without a Kea prefix the server jail only captures the relayed requests (giaddr / Relay-Forward); with one it also serves leases.
set -eu
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] && [ "$#" -ge 2 ] || exit 64
php=$(realpath "$1")
component=$(realpath "$2")
kea=${3:-}
work=$(mktemp -d /tmp/fs-relay.XXXXXXXX)
tag=${work##*.}
cli=fsr_${tag}_cli rtr=fsr_${tag}_rtr srv=fsr_${tag}_srv
pairs=''
fail() { echo "FAIL: $*" >&2; exit 1; }
cleanup() {
	rc=$?
	for j in $cli $rtr $srv; do jail -r "$j" 2>/dev/null || true; done
	for p in $pairs; do ifconfig "${p}a" destroy 2>/dev/null || true; done
	rm -rf "$work" "/var/run/fsr_${tag}_r4" "/var/run/fsr_${tag}_r6"
	exit "$rc"
}
trap cleanup EXIT INT TERM
for j in $cli $rtr $srv; do jail -c name="$j" path=/ vnet persist host.hostname="$j" allow.raw_sockets; done
pair() { p=$(ifconfig epair create); p=${p%a}; pairs="$pairs $p"; ifconfig "${p}a" vnet "$1"; ifconfig "${p}b" vnet "$2"; echo "$p"; }
down=$(pair "$rtr" "$cli")
up=$(pair "$rtr" "$srv")
jexec "$rtr" ifconfig "${down}a" inet 192.0.2.1/24 up
jexec "$rtr" ifconfig "${down}a" inet6 2001:db8:1::1/64 no_dad up
jexec "$rtr" ifconfig "${up}a" inet 198.51.100.1/24 up
jexec "$rtr" ifconfig "${up}a" inet6 2001:db8:2::1/64 no_dad up
jexec "$rtr" sysctl -q net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1 >/dev/null
jexec "$srv" ifconfig "${up}b" inet 198.51.100.10/24 up
jexec "$srv" ifconfig "${up}b" inet6 2001:db8:2::10/64 no_dad up
jexec "$srv" route -q add -inet 192.0.2.0/24 198.51.100.1
jexec "$srv" route -q add -inet6 2001:db8:1::/64 2001:db8:2::1
jexec "$cli" ifconfig "${down}b" up
jexec "$cli" ifconfig "${down}b" inet6 -ifdisabled
for j in $cli $rtr $srv; do jexec "$j" ifconfig lo0 up; done
mkdir -m 0700 "$work/cfg"
cat >"$work/cfg/config.xml" <<XML
<?xml version="1.0"?>
<freesense format="2.0"><system><hostname>relay</hostname><domain>lab.example</domain></system>
<interfaces><lan><enable/><if>${down}a</if><descr>LAN</descr><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>
<opt1><enable/><if>${up}a</if><descr>UPLINK</descr><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6></opt1></interfaces>
<dhcrelay><enable/><interface>lan</interface><agentoption/><server>198.51.100.10</server><carpstatusvip>none</carpstatusvip></dhcrelay>
<dhcrelay6><enable/><interface>lan</interface><server>2001:db8:2::10</server><carpstatusvip>none</carpstatusvip></dhcrelay6>
</freesense>
XML
relay() {
	jexec "$rtr" env FREESENSE_CONFIG_DIR="$work/cfg" FREESENSE_DHCRELAY4_DIR="/var/run/fsr_${tag}_r4" FREESENSE_DHCRELAY6_DIR="/var/run/fsr_${tag}_r6" \
		"$php" "$component/src/usr/local/sbin/freesense-dhcp-relay" "$@"
}
if [ -n "$kea" ]; then
	mkdir -m 0700 "$work/kea"
	cat >"$work/kea/kea4.json" <<JSON
{"Dhcp4": {"interfaces-config": {"interfaces": ["${up}b"], "dhcp-socket-type": "udp"}, "lease-database": {"type": "memfile", "persist": false},
 "valid-lifetime": 600, "subnet4": [{"id": 1, "subnet": "192.0.2.0/24", "pools": [{"pool": "192.0.2.100 - 192.0.2.110"}],
 "option-data": [{"name": "routers", "data": "192.0.2.1"}]}]}}
JSON
	cat >"$work/kea/kea6.json" <<JSON
{"Dhcp6": {"interfaces-config": {"interfaces": ["${up}b/2001:db8:2::10"]}, "lease-database": {"type": "memfile", "persist": false},
 "valid-lifetime": 600, "preferred-lifetime": 300, "subnet6": [{"id": 1, "subnet": "2001:db8:1::/64", "pools": [{"pool": "2001:db8:1::100 - 2001:db8:1::1ff"}]}]}}
JSON
	for f in 4 6; do
		jexec "$srv" env KEA_PIDFILE_DIR="$work/kea" KEA_LOCKFILE_DIR="$work/kea" KEA_DHCP_DATA_DIR="$work/kea" \
			daemon -o "$work/kea/kea$f.log" "$kea/sbin/kea-dhcp$f" -c "$work/kea/kea$f.json"
	done
	sleep 2
fi
jexec "$srv" tcpdump -n -l -i "${up}b" -w "$work/up.pcap" 'udp port 67 or udp port 547' >/dev/null 2>&1 &
dump=$!
jexec "$cli" tcpdump -n -l -i "${down}b" -w "$work/down.pcap" 'udp port 67 or udp port 68 or udp port 546 or udp port 547' >/dev/null 2>&1 &
dump2=$!
sleep 1
relay apply all
relay status all
argv=$(pgrep -fl 'sbin/dhcrelay' | grep -F "fsr_${tag}" || true)
echo "$argv"
echo "$argv" | grep -Eq -- "-id ${down}a -iu ${up}a -a -m replace 198\.51\.100\.10" || fail 'DHCPv4 relay argument vector'
echo "$argv" | grep -Eq -- "-6 -d -pf /var/run/fsr_${tag}_r6/dhcrelay.pid -l ${down}a -u 2001:db8:2::10%${up}a" || fail 'DHCPv6 relay argument vector'
jexec "$cli" mkdir -p /var/run/dhclient 2>/dev/null || true
jexec "$cli" dhclient -b -l "$work/client.leases" -p "$work/client.pid" "${down}b" >/dev/null 2>&1 || true
# A DHCPv6 Solicit (DUID-LL, one IA_NA) from the client's address to the relay. A host dhcpcd may own /var/run/dhcpcd (jails share /).
jexec "$cli" ifconfig "${down}b" inet6 2001:db8:1::99/64 no_dad up
cat >"$work/solicit.php" <<'PHP'
<?php
$s = socket_create(AF_INET6, SOCK_DGRAM, SOL_UDP);
socket_bind($s, '2001:db8:1::99', 546) || exit(1);
$duid = pack('nn', 3, 1) . hex2bin('020000000099');
$ia = pack('NNN', 1, 0, 0);
$packet = chr(1) . "4V" . pack('nn', 1, strlen($duid)) . $duid . pack('nn', 3, strlen($ia)) . $ia . pack('nnn', 8, 2, 0);
for ($i = 0; $i < 3; ++$i) { socket_sendto($s, $packet, strlen($packet), 0, '2001:db8:1::1', 547); usleep(300000); }
socket_set_option($s, SOL_SOCKET, SO_RCVTIMEO, ['sec' => 5, 'usec' => 0]);
$reply = '';
if (@socket_recvfrom($s, $reply, 1500, 0, $from, $port) > 0) { echo 'reply type ', ord($reply[0]), " from $from
"; }
PHP
jexec "$cli" "$php" "$work/solicit.php" >"$work/client6.log" 2>&1 &
sleep 20
kill "$dump" "$dump2" 2>/dev/null || true
wait "$dump" "$dump2" 2>/dev/null || true
echo '--- client side'
tcpdump -n -r "$work/down.pcap" 2>/dev/null | head -20
echo '--- server side' 
tcpdump -n -r "$work/up.pcap" -v 2>/dev/null | tee "$work/up.txt" | head -40
grep -Eq 'Gateway-IP 192\.0\.2\.1|giaddr 192\.0\.2\.1' "$work/up.txt" || fail 'No relayed DHCPv4 request (giaddr 192.0.2.1) reached the server side.'
grep -q 'dhcp6 relay-fwd' "$work/up.txt" || fail 'No DHCPv6 Relay-Forward reached the server side.'
echo 'PASS: both relays forwarded client requests upstream.'
if [ -n "$kea" ]; then
	grep -F 'fixed-address' "$work/client.leases" || fail 'The DHCPv4 client behind the relay got no lease.'
	cat "$work/client6.log"
	grep -q 'reply type 2 ' "$work/client6.log" || fail 'The DHCPv6 client behind the relay got no Advertise.'
	echo 'PASS: clients behind both relays got answers (DHCPv4 lease, DHCPv6 Advertise) from the upstream Kea servers.'
fi
relay stop all
pgrep -f "fsr_${tag}_r4" >/dev/null && fail 'The DHCPv4 relay did not stop.'
echo 'PASS: stop.'
