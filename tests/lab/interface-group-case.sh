#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced only by the private --interface-groups VNET topology in wan-vnet.sh.
# shellcheck disable=SC2154,SC2016
[ "$groups" = yes ] && [ "$store" = /cfg ] && [ -d "$EV" ] || exit 64
lan=fswan_${suffix}_lan
client=fswan_${suffix}_client
jail -f /dev/null -c name="$client" path=/ host.hostname="$client" persist vnet allow.raw_sockets
created="$client $created"
jexec "$client" ifconfig lo0 inet 127.0.0.1/8 up
pair_to() {
	left=$(ifconfig epair create)
	if ! ifconfig "$left" description "$edge"; then ifconfig "$left" destroy; exit 1; fi
	extra_pairs="$left $extra_pairs"; right=${left%a}b
	ifconfig "$left" vnet "$1"; ifconfig "$right" vnet "$2"
	jexec "$1" ifconfig "$left" inet "$3" up
	jexec "$2" ifconfig "$right" inet "$4" up
}
pair_to "$edge" "$lan" 192.0.2.1/24 192.0.2.2/24; lan_dev=$left; lan_peer=$right
pair_to "$edge" "$client" 203.0.113.1/24 203.0.113.2/24; opt=$left; opt_peer=$right
pair_to "$edge" "$client" 172.31.254.1/30 172.31.254.2/30; excluded=$left; excluded_peer=$right
cat >"$jroot/cfg/config.xml" <<CONFIG
<freesense format="2.0"><interfaces>
<lan><enable/><if>$lan_dev</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
<wan><enable/><if>$pair</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>
<opt1><enable/><if>$opt</if><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></opt1>
<opt2><enable/><if>$excluded</if><ipaddr>172.31.254.1</ipaddr><subnet>30</subnet></opt2>
</interfaces><firewall/></freesense>
CONFIG
fw() { jexec "$edge" env FREESENSE_CONFIG_DIR=/cfg /usr/local/bin/php /usr/local/sbin/freesense-firewall "$@"; }
settings() { jexec "$edge" /usr/local/bin/php /fixture/tests/lab/interface-group-settings.php "$1"; }
field() { /usr/local/bin/php -r '$v=json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR); foreach(array_slice($argv,1) as $k)$v=$v[$k];echo $v;' "$@"; }
digest() { fw check | field candidate_sha256; }
activate() { [ "$(fw apply "$1" | field active_sha256)" = "$1" ] || fail 'Different policy activated.'; }
refused() { name=$1; shift; if "$@" >"$EV/$name.txt" 2>&1; then fail "Unexpected success: $name"; fi; }
start_dhcp_peer --single
run_cli apply-wan
for _ in $(jot 20); do grep -qx ack "$work/server.log" && jexec "$edge" route -n get default >/dev/null 2>&1 && break; sleep 1; done
grep -qx ack "$work/server.log"; cp "$work/server.log" "$EV/dhcp.txt"
jexec "$edge" route -n get default >"$EV/dhcp-default.txt"; grep -Fq 'gateway: 198.51.100.1' "$EV/dhcp-default.txt"
jexec "$edge" sysctl net.inet.ip.forwarding=1 >/dev/null
pair_to "$peer" "$client" 10.7.0.1/30 10.7.0.2/30
jexec "$peer" sysctl net.inet.ip.forwarding=1 >/dev/null
jexec "$peer" route -n add -net 192.0.2.0/24 198.51.100.2 >/dev/null
jexec "$lan" route -n add default 192.0.2.1 >/dev/null
jexec "$client" route -n add -host 192.0.2.2 10.7.0.1 >/dev/null
jexec "$edge" route -n add -host 10.7.0.2 203.0.113.2 >/dev/null
jexec "$edge" route -n get 10.7.0.2 >"$EV/fib-return.txt"; grep -Fq "interface: $opt" "$EV/fib-return.txt"
caps=''; workers=''; io="$EV/peers"; mkdir -m 0700 "$io"
capture() {
	jexec "$1" tcpdump --immediate-mode -U -n -p -s 192 -i "$2" -w "$EV/$3.pcap" 'port 31234 or port 31235 or port 31236' >"$EV/$3.tap" 2>&1 &
	caps="$! $caps"
	for _ in $(jot 40); do grep -q 'listening on' "$EV/$3.tap" && return; sleep .1; done
	fail 'Could not start private capture.'
}
capture "$peer" "$other" wan; capture "$client" "$opt_peer" opt1
capture "$client" "$excluded_peer" opt2; capture "$lan" "$lan_peer" lan
peer_script=$component/tests/lab/interface-group-peer.php
listen() {
	tag=$1-$2
	jexec "$lan" /usr/local/bin/php "$peer_script" server "$io" "$1" "$2" "$tag" &
	workers="$! $workers"
	for _ in $(jot 30); do [ ! -f "$io/$tag.ready" ] || return 0; sleep .1; done
	fail 'Private listener did not become ready.'
}
listen tcp 31234; listen udp 31234; listen udp 31235; listen udp 31236
port=42000
client_route() {
	jexec "$client" route -n delete -host 192.0.2.2 >/dev/null
	jexec "$client" route -n add -host 192.0.2.2 "$1" >/dev/null
	jexec "$client" route -n get 192.0.2.2 | grep -Fq "gateway: $1"
}
probe_flow() {
	tag=$1; via=$2; proto=$3; destination=$4; outcome=$5
	case "$via" in
		wan) source=10.7.0.2; gateway=10.7.0.1;;
		opt1) source=203.0.113.2; gateway=203.0.113.1;;
		opt2) source=172.31.254.2; gateway=172.31.254.1;;
		*) exit 64;;
	esac
	client_route "$gateway"
	port=$((port+1))
	echo "$tag $via $proto $source $port $destination $outcome" >>"$EV/exchanges.txt"
	if ! jexec "$client" /usr/local/bin/php "$peer_script" "$outcome" "$io" "$proto" "$destination" "$tag" "$source:$port"; then
		jexec "$edge" pfctl -vvsr >"$EV/mismatch-rules.txt"; fail "Peer expectation failed: $tag"
	fi
}
# Baseline all three ingress paths before attributing a denial to this policy.
for role in wan opt1 opt2; do probe_flow "before-$role" "$role" udp 31234 pass; done
settings create >"$EV/created.json"; narrow=$(field 0 id <"$EV/created.json"); office=$(field 1 id <"$EV/created.json")
revision=$(fw list | field revision)
fw save "$revision" >"$EV/rules.json" <<ROWS
[
 {"interface":"opt1","action":"block","enabled":true,"protocol":"tcp/udp","source":"any","destination":"192.0.2.2","destination_port":31234},
 {"interface":"opt1","action":"pass","enabled":true,"protocol":"udp","source":"any","destination":"192.0.2.2","destination_port":31235},
 {"interface":"group:$office","action":"pass","enabled":true,"protocol":"tcp/udp","source":"any","destination":"192.0.2.2","destination_port":31234},
 {"interface":"group:$office","action":"block","enabled":true,"protocol":"udp","source":"any","destination":"192.0.2.2","destination_port":31235},
 {"interface":"group:$office","action":"pass","enabled":true,"protocol":"udp","source":"any","destination":"192.0.2.2","destination_port":31236},
 {"interface":"group:$narrow","action":"block","enabled":true,"protocol":"udp","source":"any","destination":"192.0.2.2","destination_port":31236}
]
ROWS
original=$(digest); fw preview-saved >"$EV/original.pf"
jexec "$edge" pfctl -q -n -R -N -o none -v -f - <"$EV/original.pf" >"$EV/original-canonical.pf"
jexec "$edge" ifconfig "$opt" down
refused member-down fw apply "$original"
jexec "$edge" ifconfig "$opt" up
activate "$original"
jexec "$edge" pfctl -sr >"$EV/original-native.txt"
if grep -Fq 'reply-to' "$EV/original-native.txt"; then fail 'Unexpected forced reply path on group rules.'; fi
# An unrelated, same-named OS group on this excluded device must not grant access.
jexec "$edge" ifconfig "$excluded" group Offices
probe_flow wan-default-fib wan tcp 31234 pass
probe_flow opt-allow opt1 udp 31234 pass
probe_flow excluded-deny opt2 udp 31234 deny
probe_flow precedence-vs-opt opt1 udp 31235 deny
probe_flow first-group-denies opt1 udp 31236 deny
probe_flow second-group-wan wan udp 31236 pass
jexec "$edge" pfctl -vvsr >"$EV/original-counters.txt"
settings rename >"$EV/renamed.json"; [ "$office" = "$(field 1 id <"$EV/renamed.json")" ]; [ "$original" = "$(digest)" ]
fw recover >"$EV/rename-recovery.json"
settings swap-devices >"$EV/reassigned.json"; [ "$original" != "$(digest)" ]
refused reassigned-apply fw apply "$original"; refused reassigned-recover fw recover
jexec "$edge" pfctl -sr | cmp -s - "$EV/original-native.txt" || fail 'Refused reassignment changed the kernel.'
settings swap-devices >/dev/null; [ "$original" = "$(digest)" ]
client_route 203.0.113.1
for protocol in tcp udp; do
	port=$((port+1)); echo "hold $protocol $port" >>"$EV/held.txt"
	jexec "$client" /usr/local/bin/php "$peer_script" hold "$io" "$protocol" 31234 "$protocol" "203.0.113.2:$port" &
	workers="$! $workers"
done
hold_phase() {
	printf %s "$1" >"$io/next"; mv "$io/next" "$io/phase"
	for _ in $(jot 40); do [ ! -f "$io/tcp.$1" ] || [ ! -f "$io/udp.$1" ] || return 0; sleep .1; done
	fail "Previously established sessions did not continue after $1."
}
hold_phase original
settings only-wan >"$EV/removed.json"; reduced=$(digest); [ "$reduced" != "$original" ]
refused stale-apply fw apply "$original"; refused stale-recover fw recover
probe_flow draft-still-live opt1 udp 31234 pass
activate "$reduced"
hold_phase reduced
probe_flow reduced-new-deny opt1 tcp 31234 deny
probe_flow reduced-new-udp-deny opt1 udp 31234 deny
probe_flow reduced-fallback opt1 udp 31235 pass
probe_flow reduced-wan wan udp 31234 pass
refused stale-rollback fw rollback "$reduced"
settings both >"$EV/restored.json"
[ "$(fw rollback "$reduced" | field active_sha256)" = "$original" ]
probe_flow restored-opt opt1 tcp 31234 pass
touch "$io/stop"
for pid in $workers; do wait "$pid"; done
# Confirm a cold kernel restores the first map after a successful rollback.
jexec "$edge" pfctl -qd; jexec "$edge" pfctl -q -F all
for _ in $(jot 60); do jexec "$edge" pfctl -si 2>/dev/null | grep -Eq 'current entries[[:space:]]+0([[:space:]]|$)' && break; sleep .2; done
[ "$(fw recover | field active_sha256)" = "$original" ]; jexec "$edge" pfctl -sr >"$EV/recovered-native.txt"
cmp -s "$EV/original-native.txt" "$EV/recovered-native.txt"
rm -f "$io/stop" "$io/udp-31234.ready"; workers=''
listen udp 31234
probe_flow cold-recovered-opt opt1 udp 31234 pass
settings empty >"$EV/empty.json"; empty_digest=$(digest); activate "$empty_digest"
jexec "$edge" pfctl -sr >"$EV/empty-native.txt"
if grep -Fq "FS_G_$office" "$EV/empty-native.txt"; then fail 'Empty group still grants access.'; fi
probe_flow empty-wan-denied wan udp 31234 deny
touch "$io/stop"; for pid in $workers; do wait "$pid"; done
jexec "$edge" ifconfig "$excluded" | grep -F 'Offices' >"$EV/foreign-group.txt"
for pid in $caps; do kill -INT "$pid"; done
for pid in $caps; do wait "$pid"; done
printf '%s\n' "original=$original" "reduced=$reduced" "empty=$empty_digest" >"$EV/digests.txt"
echo 'Verified four-interface policy, group precedence, ordinary FIB on DHCP WAN, rename, retained states, reviewed membership, rollback and recovery.'
