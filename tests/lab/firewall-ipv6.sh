#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced only inside the private three-jail PF acceptance launcher.
# shellcheck disable=SC2154
case "$1" in --ipv6-lab|--logging-lab|--floating-lab|--port-alias-lab) ;; *) exit 64;; esac
host_switch=$(sysctl -n net.inet6.ip6.forwarding)
left=${inside%a}b
right=${outside%a}b
address6() {
	jexec "$1" ifconfig "$2" inet6 -ifdisabled
	jexec "$1" ifconfig "$2" inet6 "$3" prefixlen 64
}
address6 "$router" "$inside" 2001:db8:1::1
address6 "$router" "$outside" 2001:db8:2::1
address6 "$lan" "$left" 2001:db8:1::2
address6 "$lan" "$left" 2001:db8:1::3
address6 "$wan" "$right" 2001:db8:2::2
jexec "$router" sysctl net.inet6.ip6.forwarding=1
# Use permanent neighbors so the fixture evaluates its explicit ICMPv6 rules independently of dynamic discovery.
neighbor() {
	mac=$(jexec "$3" ifconfig "$4" | awk '$1=="ether" {print $2}')
	jexec "$1" ndp -s "$2" "$mac"
}
neighbor "$router" 2001:db8:1::2 "$lan" "$left"
neighbor "$router" 2001:db8:1::3 "$lan" "$left"
neighbor "$router" 2001:db8:2::2 "$wan" "$right"
neighbor "$lan" 2001:db8:1::1 "$router" "$inside"
neighbor "$wan" 2001:db8:2::1 "$router" "$outside"
jexec "$lan" route -n add -inet6 2001:db8:2::/64 2001:db8:1::1 >/dev/null
jexec "$wan" route -n add -inet6 2001:db8:1::/64 2001:db8:2::1 >/dev/null
ping6() { jexec "$1" /sbin/ping -6 -n -q -c 1 -t 2 -S "$2" "$3" ; }
for _ in $(jot 6); do ping6 "$lan" 2001:db8:1::2 2001:db8:2::2 >/dev/null 2>&1 && break; sleep 1; done
ping6 "$lan" 2001:db8:1::2 2001:db8:2::2 >/dev/null
ping6 "$lan" 2001:db8:1::3 2001:db8:2::2 >/dev/null
if [ "$1" = --port-alias-lab ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/port-alias.sh"
	exit 0
fi
if [ "$1" = --floating-lab ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/floating-policy.sh"
	exit 0
fi
cat >"$work/config.xml" <<CONFIG
<freesense format="2.0"><interfaces>
<lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
<wan><enable/><if>$outside</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan>
</interfaces></freesense>
CONFIG
revision=$(operator list | json_field revision)
logging=false
[ "$1" != --logging-lab ] || logging=true
operator save "$revision" >/dev/null <<RULES
[{"action":"block","enabled":true,"log":$logging,"family":"inet6","source":"2001:db8:1::3","destination":"any"},
 {"action":"pass","enabled":true,"log":$logging,"family":"inet6","source":"2001:db8:1::/64","destination":"2001:db8:2::2","protocol":"icmp","icmp_types":[128,129]},
 {"action":"pass","enabled":true,"family":"inet6","source":"2001:db8:1::/64","destination":"2001:db8:2::/64","protocol":"tcp/udp","destination_port":18080,"destination_port_end":18081},
 {"action":"pass","enabled":true,"source":"192.0.2.2","destination":"198.51.100.2","protocol":"icmp","icmp_types":[8]}]
RULES
digest=$(operator check | json_field candidate_sha256)
[ "$(operator apply "$digest" | json_field active_sha256)" = "$digest" ] || fail 'The native IPv6 readback did not confirm its candidate.'
jexec "$router" pfctl -sr
if [ "$1" = --logging-lab ]; then
	# On FreeBSD 16 the module exposes pflog0 as a BPF tap within the VNET.
	jexec "$router" timeout 15 tcpdump -n -e -l -t -c 2 -i pflog0 'icmp6 and dst host 2001:db8:2::2' >"$work/pflog-capture" 2>&1 &
	peer_pid=$!
	for _ in $(jot 5); do grep -q 'listening on pflog0' "$work/pflog-capture" && break; sleep 1; done
	grep -q 'listening on pflog0' "$work/pflog-capture" || fail 'The isolated PF log capture did not start.'
fi
before=$(packets 2)
ping6 "$lan" 2001:db8:1::2 2001:db8:2::2 | grep -F '0.0% packet loss'
after=$(packets 2)
[ "$after" -gt "$before" ] || fail 'The permitted IPv6 echo rule did not count a new flow.'
echo "IPv6 echo exchange raised PF @2 packets $before -> $after."
before=$(packets 1)
if ping6 "$lan" 2001:db8:1::3 2001:db8:2::2 >/dev/null; then fail 'Earlier IPv6 host block was bypassed.'; fi
after=$(packets 1)
[ "$after" -gt "$before" ] || fail 'The earlier IPv6 host block did not see the denied flow.'
echo "IPv6 overlapping host block raised PF @1 packets $before -> $after."
if [ "$1" = --logging-lab ]; then
	wait "$peer_pid" || { cat "$work/pflog-capture" >&2; fail 'Missing expected PF log events.'; }
	peer_pid=''
	grep -E "pass in on $inside: .*2001:db8:1::2 > 2001:db8:2::2" "$work/pflog-capture"
	grep -E "block in on $inside: .*2001:db8:1::3 > 2001:db8:2::2" "$work/pflog-capture"
	echo 'Passed and blocked flows appeared on the isolated native PF logging interface.'
fi
probe "$lan" 192.0.2.2 198.51.100.2 >/dev/null
/usr/local/bin/php "$component/tests/lab/transport.php" suite6 "$router" "$lan" "$wan" "$inside"
before=$(packets 0)
if ping6 "$wan" 2001:db8:2::2 2001:db8:1::3 >/dev/null; then fail 'New WAN IPv6 flow escaped the default block.'; fi
after=$(packets 0)
[ "$after" -gt "$before" ] || fail 'The default block did not count the new WAN flow.'
echo "Unsolicited IPv6 WAN echo raised default PF @0 packets $before -> $after."
[ "$(operator status | json_field active_sha256)" = "$digest" ] || fail 'The verified mixed-family generation changed.'
listed=$(operator list)
revision=$(printf '%s' "$listed" | json_field revision)
# shellcheck disable=SC2016
printf '%s' "$listed" | /usr/local/bin/php -r '
    $rules = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR)["rules"];
    $rules[1]["icmp_types"] = [129];
    echo json_encode($rules, JSON_THROW_ON_ERROR);
' | operator save "$revision" >/dev/null
digest=$(operator check | json_field candidate_sha256)
[ "$(operator apply "$digest" | json_field active_sha256)" = "$digest" ] || fail 'Reply-only IPv6 policy did not activate.'
jexec "$router" pfctl -F states >/dev/null
before=$(packets 0)
if ping6 "$lan" 2001:db8:1::2 2001:db8:2::2 >/dev/null; then fail 'An omitted IPv6 request type passed.'; fi
after=$(packets 0)
[ "$after" -gt "$before" ] || fail 'Reply-only IPv6 policy did not count the excluded ICMPv6 request.'
echo "IPv6 ICMP type 128 excluded by reply-only policy, default PF @0 packets $before -> $after."
[ "$(sysctl -n net.inet6.ip6.forwarding)" = "$host_switch" ] || fail 'Host IPv6 forwarding changed.'
echo "Host net.inet6.ip6.forwarding remained $host_switch."
echo 'PASS IPv6 PF allow/block, ICMP types, TCP/UDP ranges, stateful replies, IPv4 coexistence and host isolation.'
