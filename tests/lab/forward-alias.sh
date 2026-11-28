#!/bin/sh
# shellcheck disable=SC1091
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run only in the private NAT topology established by the opt-in launcher.
# shellcheck disable=SC2154
[ "$1" = --forward-alias-lab ] || [ "$1" = --hostname-nat-lab ] || exit 64
external_peer() {
	target=${router%_router}_$1
	jail -f /dev/null -c name="$target" host.hostname="$target" path=/ persist vnet allow.raw_sockets
	created_jails="$target $created_jails"
	link=$(ifconfig epair create)
	if ! ifconfig "$link" description "$router"; then
		ifconfig "$link" destroy
		fail 'Could not mark the upstream link.'
	fi
	created_pairs="$link $created_pairs"
	peer=${link%a}b
	ifconfig "$link" vnet "$wan"
	ifconfig "$peer" vnet "$target"
	jexec "$wan" ifconfig "$link" inet "$2/27" up
	jexec "$target" ifconfig lo0 inet 127.0.0.1/8 up
	jexec "$target" ifconfig "$peer" inet "$3/27" up
	if [ "$1" = extb ]; then jexec "$target" ifconfig "$peer" inet 203.0.113.35/32 alias; fi
	jexec "$target" route add default "$2" >/dev/null
}
external_peer exta 203.0.113.1 203.0.113.2
external_peer extb 203.0.113.33 203.0.113.34
client_a=${router%_router}_exta
client_b=${router%_router}_extb
jexec "$wan" sysctl net.inet.ip.forwarding=1 >/dev/null
jexec "$router" route add default 198.51.100.2 >/dev/null
jexec "$lan" route add -net 203.0.113.0/24 192.0.2.1 >/dev/null
probe "$client_a" 203.0.113.2 192.0.2.2 >/dev/null || fail 'First external peer cannot route to LAN.'
probe "$client_b" 203.0.113.34 192.0.2.2 >/dev/null || fail 'Second external peer cannot route to LAN.'
probe "$client_b" 203.0.113.35 192.0.2.2 >/dev/null || fail 'Negative-control source cannot route to LAN.'
routing stop

exchange() {
	proto=$1 ip=$2 from=$3 public=$4 expected=$5
	case "$ip" in 203.0.113.2) from_jail=$client_a ;; *) from_jail=$client_b ;; esac
	before=$(packets 0)
	program=$component/tests/lab/forward-alias-peer.php
	: > "$work/ready"
	jexec "$lan" /usr/local/bin/php "$program" serve "$proto" "$ip" "$from" "$public" "$expected" > "$work/ready" &
	peer_pid=$!
	retry=0
	while ! grep -qx ready "$work/ready" && [ "$retry" -lt 50 ]; do retry=$((retry+1)); sleep 0.1; done
	grep -qx ready "$work/ready" || fail 'All candidate target ports must have live listeners.'
	request=0 served=0
	jexec "$from_jail" /usr/local/bin/php "$program" client "$proto" "$ip" "$from" "$public" "$expected" || request=$?
	wait "$peer_pid" || served=$?
	peer_pid=''
	if [ "$expected" = 0 ]; then
		[ "$request/$served" = 2/2 ] && [ "$(packets 0)" -gt "$before" ] || fail "Negative control failed: $proto $ip:$from."
		echo "DENY $proto $ip:$from -> 198.51.100.1:$public; default block counter rose; all private services received zero."
	else
		[ "$request/$served" = 0/0 ] || fail "Missing specific translation for $proto $ip:$from."
	fi
}
forwards() { jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-forward" "$@"; }
activate() {
	digest=$(operator check | json_field candidate_sha256)
	[ "$(operator apply "$digest" | json_field active_sha256)" = "$digest" ] || fail 'Apply failed to confirm candidate.'
	[ "$(operator status | json_field active_sha256)" = "$digest" ] || fail 'Kernel policy differs from the checked draft.'
}
cat > "$work/config.xml" <<CONFIG
<freesense format="2.0"><interfaces>
<lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
<wan><enable/><if>$outside</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.2</upstream4></wan>
</interfaces></freesense>
CONFIG
aliases() { jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-alias" "$@"; }
set_alias() {
	catalog=$1 name=$2 members=$3
	if [ "$catalog" = ports ]; then
		rev=$(aliases --ports list | json_field revision)
		printf '%s\n' "$members" | aliases --ports set "$rev" "$name" >/dev/null
	else
		rev=$(aliases list | json_field revision)
		printf '%s\n' "$members" | aliases set "$rev" "$name" >/dev/null
	fi
}
if [ "$1" = --hostname-nat-lab ]; then
	. "$component/tests/lab/hostname-nat-case.sh"
	return
fi
set_alias addresses FirstPeer '["203.0.113.0/28","2001:db8::2"]'
set_alias addresses ExternalPeers '["@FirstPeer"]'
set_alias ports IncomingRange '["21510","21511"]'
set_alias ports PublicPorts '["@IncomingRange","21520"]'
set_alias ports PeerPorts '["45100:45119","45200:45219"]'
# The same public alias is reserved by remote peers with disjoint IPv4 membership.
forwards replace "$(forwards list | json_field revision)" >/dev/null <<'JSON'
[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","enabled":true,"protocol":"tcp/udp","source":"@ExternalPeers","source_port_alias":"PeerPorts","public_port_alias":"PublicPorts","target":"192.0.2.2","target_port":31510},
 {"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","enabled":true,"protocol":"tcp/udp","source":"203.0.113.34","source_port_alias":"PeerPorts","public_port_alias":"PublicPorts","target":"192.0.2.2"}]
JSON
# Exercise the address alias simultaneously in filtering and RDR, and enable tagged proofs.
operator save "$(operator list | json_field revision)" >/dev/null <<'JSON'
[{"enabled":true,"action":"block","protocol":"udp","source":"@ExternalPeers","destination":"192.0.2.200","destination_port":65432,"tag":"labmarker"}]
JSON
activate
first=$digest
routing start
jexec "$router" pfctl -sn
jexec "$router" pfctl -sr
native_first=$(jexec "$router" pfctl -sr | sha256 -q)
nat_first=$(jexec "$router" pfctl -sn | sha256 -q)
tables_first=$(jexec "$router" pfctl -s Tables)
[ "$(printf '%s\n' "$tables_first" | wc -w)" -eq 1 ] || fail 'Filter and NAT should share one native table.'
for transport in tcp udp; do
	exchange "$transport" 203.0.113.2 45101 21510 31510
	exchange "$transport" 203.0.113.2 45102 21511 31510
	exchange "$transport" 203.0.113.2 45202 21520 31510
	exchange "$transport" 203.0.113.34 45103 21510 21510
	exchange "$transport" 203.0.113.34 45104 21511 21511
	exchange "$transport" 203.0.113.35 45105 21510 0
	exchange "$transport" 203.0.113.2 45120 21511 0
	exchange "$transport" 203.0.113.2 45106 21512 0
done
set_alias ports IncomingRange '["21521"]'
set_alias addresses FirstPeer '["203.0.113.35"]'
[ "$(operator status | json_field active_sha256)" = "$first" ] || fail 'NAT changed before operator approval.'
activate
changed=$digest
[ "$changed" != "$first" ] || fail 'The changed catalog retained its review digest.'
for transport in tcp udp; do
	exchange "$transport" 203.0.113.35 45107 21521 31510
	exchange "$transport" 203.0.113.34 45108 21521 21521
	exchange "$transport" 203.0.113.2 45109 21520 0
	exchange "$transport" 203.0.113.35 45110 21510 0
done
[ "$(operator rollback "$changed" | json_field active_sha256)" = "$first" ]
[ "$(operator status | json_field configured_sha256)" = "$changed" ]
exchange udp 203.0.113.2 45111 21511 31510
exchange tcp 203.0.113.35 45112 21510 0
jexec "$router" pfctl -qd
jexec "$router" pfctl -q -F all
for _ in $(jot 60); do jexec "$router" pfctl -si 2>/dev/null | grep -Eq 'current entries[[:space:]]+0([[:space:]]|$)' && break; sleep .2; done
[ "$(operator recover | json_field active_sha256)" = "$first" ] || fail 'Cold NAT recovery returned another generation.'
[ "$(jexec "$router" pfctl -sn | sha256 -q)" = "$nat_first" ] && [ "$(jexec "$router" pfctl -sr | sha256 -q)" = "$native_first" ] || fail 'Cold native rules differ.'
[ "$(jexec "$router" pfctl -s Tables)" = "$tables_first" ]
exchange udp 203.0.113.34 45113 21511 21511
exchange tcp 203.0.113.2 45114 21520 31510
exchange udp 203.0.113.35 45115 21510 0
echo "Passed five-VNET nested address and port alias transfers, adjacent refusals, translated replies, rollback and cold recovery."
