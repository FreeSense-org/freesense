#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced by the existing private three-jail/two-epair PF runtime launcher.
# shellcheck disable=SC2154
[ "$1" = --static-ipv6-lab ] || exit 64
host_v6=$(sysctl -n net.inet6.ip6.forwarding)
host_routes=$(netstat -rn -f inet6)
inside_peer=${inside%a}b
outside_peer=${outside%a}b
v6() { jexec "$router" env "FREESENSE_CONFIG_DIR=$work" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-ipv6" "$@"; }
off() { [ "$(jexec "$router" sysctl -n net.inet6.ip6.forwarding)" = 0 ]; }
reach() { jexec "$1" ping -6 -n -q -c 2 -t 4 -S "$2" "$3"; }
address_peer() {
	jexec "$1" ifconfig "$2" inet6 -ifdisabled auto_linklocal
	jexec "$1" ifconfig "$2" inet6 "$3" prefixlen 64 alias
}
address_peer "$lan" "$inside_peer" 2001:db8:1::2
address_peer "$wan" "$outside_peer" 2001:db8:2::2
jexec "$wan" ifconfig lo0 inet6 2001:db8:3::7 prefixlen 128 alias
jexec "$lan" route -n add -inet6 default 2001:db8:1::1 >/dev/null
jexec "$wan" route -n add -inet6 2001:db8:1::/64 2001:db8:2::1 >/dev/null
candidate ''
v6 save 2001:db8:1::1/64 2001:db8:2::1/64 2001:db8:2::2
if v6 start; then fail 'IPv6 started before any firewall confirmation.'; fi
off || fail 'IPv6 already forwarded without confirmation.'
revision=$(operator list | json_field revision)
operator save "$revision" >/dev/null <<'POLICY'
[
 {"enabled":true,"action":"pass","source":"192.0.2.0/24","destination":"198.51.100.0/24"},
 {"enabled":true,"family":"inet6","action":"pass","source":"2001:db8:1::/64","destination":"2001:db8:3::7","protocol":"icmp","icmp_types":[128,129]}
]
POLICY
digest=$(operator check | json_field candidate_sha256)
[ "$(operator apply "$digest" | json_field active_sha256)" = "$digest" ]
jexec "$router" pfctl -sr | awk '/icmp6-type (neighbrsol|neighbradv)/ {n++} END {print "Confirmed native Neighbor Discovery rules:",n; exit n!=38}'
jexec "$router" ifconfig "$outside" inet6 accept_rtadv
if v6 start; then fail 'Adopted a router-advertisement managed WAN.'; fi
off
jexec "$router" ifconfig "$outside" inet6 -accept_rtadv
v6 start
v6 start
[ "$(jexec "$router" sysctl -n net.inet6.ip6.forwarding)" = 1 ]
for name in "$router" "$lan" "$wan"; do jexec "$name" ndp -c >/dev/null; done
reach "$lan" 2001:db8:1::2 2001:db8:3::7
for entry in "$router:2001:db8:1::2" "$router:2001:db8:2::2" "$lan:2001:db8:1::1" "$wan:2001:db8:2::1"; do
	name=$(echo "$entry" | cut -d: -f1)
	addr=$(echo "$entry" | cut -d: -f2-)
	jexec "$name" ndp -an | awk -v address="$addr" '$1==address && $2!="(incomplete)" && $4!="permanent"{print; found=1} END{exit !found}'
done
if reach "$wan" 2001:db8:2::2 2001:db8:1::2; then fail 'Unsolicited IPv6 WAN traffic passed.'; fi
probe "$lan" 192.0.2.2 198.51.100.2 >/dev/null
v6 stop
off
if reach "$lan" 2001:db8:1::2 2001:db8:3::7; then fail 'IPv6 traffic was routed after stop.'; fi
probe "$lan" 192.0.2.2 198.51.100.2 >/dev/null
jexec "$router" route -n change -inet6 default 2001:db8:2::9 >/dev/null
if v6 start; then fail 'Replaced foreign IPv6 default gateway.'; fi
off
jexec "$router" route -n get -inet6 default | grep 'gateway: 2001:db8:2::9'
jexec "$router" route -n delete -inet6 default >/dev/null
ll=$(jexec "$wan" ifconfig "$outside_peer" | awk '$1=="inet6" && $2~/^fe80:/ {split($2,a,"%"); print a[1]; exit}')
[ -n "$ll" ]
v6 save 2001:db8:1::1/64 2001:db8:2::1/64 "$ll"
v6 start
jexec "$router" route -n get -inet6 default | grep -F "gateway: $ll%$outside"
reach "$lan" 2001:db8:1::2 2001:db8:3::7
v6 stop
jexec "$router" ifconfig "$inside" inet6 2001:db8:9::9 prefixlen 64 alias
if v6 start; then fail 'Ignored a foreign IPv6 address.'; fi
off
jexec "$router" ifconfig "$inside" | grep '2001:db8:9::9'
jexec "$router" ifconfig "$inside" inet6 2001:db8:9::9 -alias
jexec "$router" ifconfig "$inside" inet6 2001:db8:1::1 -alias
v6 save 2001:db8:1::2/64 2001:db8:2::1/64 "$ll"
if v6 start; then fail 'Duplicate LAN address passed native DAD.'; fi
off
jexec "$router" ifconfig "$inside" | grep -E '2001:db8:1::2.*duplicated'
[ "$(sysctl -n net.inet6.ip6.forwarding)" = "$host_v6" ] && [ "$(netstat -rn -f inet6)" = "$host_routes" ]
echo 'Native static IPv6 start/stop, global and scoped gateways, ordinary ND, routed policy, foreign refusal and independent IPv4 passed.'
