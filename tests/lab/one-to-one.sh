#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# shellcheck disable=SC2154
[ "$1" = --one-to-one-lab ] || exit 64
jexec "$wan" route add -net 203.0.113.0/24 198.51.100.1 >/dev/null
seqno=26020
exchange() {
	seqno=$((seqno+1))
	: > "$work/ready"
	test_peer=$component/tests/lab/nat-endpoint.php
	jexec "$1" /usr/local/bin/php "$test_peer" server "$3" "$5" "$6" "$seqno" "$7" >"$work/ready" &
	peer_pid=$!
	for _ in $(jot 40); do grep -qx ready "$work/ready" && break; sleep .05; done
	grep -qx ready "$work/ready" || fail 'Receiver did not bind.'
	jexec "$2" /usr/local/bin/php "$test_peer" client "$3" "$4" "$6" "$seqno" "$7" || { jexec "$router" pfctl -vvsr; jexec "$router" pfctl -ss; fail 'Translation did not reach the expected application.'; }
	wait "$peer_pid"
	peer_pid=''
}


deny_tcp() {
	seqno=$((seqno+1))
	: > "$work/ready"
	jexec "$lan" /usr/local/bin/php "$component/tests/lab/nat-endpoint.php" server "$1" "$3" "$4" "$seqno" "$1" >"$work/ready" &
	peer_pid=$!
	for _ in $(jot 40); do grep -qx ready "$work/ready" && break; sleep .05; done
	grep -qx ready "$work/ready" || fail 'Negative-control listener did not bind.'
	rc=0
	jexec "$wan" /usr/local/bin/php "$component/tests/lab/nat-endpoint.php" client "$1" "$2" "$4" "$seqno" "$1" || rc=$?
	[ "$rc" = 2 ] || fail 'Client acquired an unexpected path.'
	rc=0
	wait "$peer_pid" || rc=$?
	peer_pid=''
	[ "$rc" = 2 ] || fail 'Denied receiver accepted a connection.'
	echo "Denied fresh TCP $1:$seqno -> $2:$4 with $3 listening."
}
jexec "$lan" ifconfig "${inside%a}b" inet 192.0.2.17/32 alias
jexec "$lan" ifconfig "${inside%a}b" inet 192.0.2.18/32 alias
cat >"$work/config.xml" <<CONFIG
<freesense format="2.0"><interfaces><wan><if>$outside</if><enable/><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan>
<lan><if>$inside</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>
CONFIG
# Controls use a real RDR on the same external host and broad automatic outbound NAT.
fwforward() { jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-forward" "$@"; }
printf '%s\n' '[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","enabled":true,"protocol":"tcp","public_port":26001,"target":"192.0.2.3","target_port":26001}]' \
	| fwforward replace "$(fwforward list | json_field revision)" >/dev/null
operator nat-set "$(operator nat | json_field revision)" automatic >/dev/null
host='{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","enabled":true,"external":"198.51.100.1","internal":"192.0.2.2","destination":"198.51.100.2"}'
block='{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","enabled":true,"external":"203.0.113.16","internal":"192.0.2.16/30","destination":"198.51.100.2"}'
rows() { printf '[%s,%s]\n' "$host" "$1"; }
rows "$block" | operator one-to-one-replace "$(operator one-to-one | json_field revision)" >/dev/null
activate() {
	digest=$(operator check | json_field candidate_sha256)
	[ "$(operator apply "$digest" | json_field active_sha256)" = "$digest" ] || fail 'Unconfirmed 1:1 generation.'
	[ "$(operator status | json_field active_sha256)" = "$digest" ] || fail 'Incorrect observed generation.'
	jexec "$router" pfctl -sn
}
activate
routing start
deny_tcp 198.51.100.2 203.0.113.17 192.0.2.17 26000
operator save "$(operator list | json_field revision)" <<'JSON' >/dev/null
[{"enabled":true,"action":"pass","protocol":"tcp","source":"192.0.2.0/24","destination":"198.51.100.0/24","tag":"classed"},
 {"enabled":true,"action":"pass","interface":"wan","protocol":"tcp","source":"any","destination":"192.0.2.0/24","destination_port":26000}]
JSON
activate
previous=$digest
exchange "$wan" "$lan" 192.0.2.17 198.51.100.2 198.51.100.2 26002 203.0.113.17
exchange "$wan" "$lan" 192.0.2.18 198.51.100.2 198.51.100.2 26002 203.0.113.18
exchange "$wan" "$lan" 192.0.2.17 198.51.100.3 198.51.100.3 26002 198.51.100.1
exchange "$wan" "$lan" 192.0.2.2 198.51.100.2 198.51.100.2 26002 198.51.100.1
exchange "$lan" "$wan" 198.51.100.2 203.0.113.17 192.0.2.17 26000 198.51.100.2
exchange "$lan" "$wan" 198.51.100.2 203.0.113.18 192.0.2.18 26000 198.51.100.2
exchange "$lan" "$wan" 198.51.100.2 198.51.100.1 192.0.2.2 26000 198.51.100.2
exchange "$lan" "$wan" 198.51.100.2 198.51.100.1 192.0.2.3 26001 198.51.100.2
deny_tcp 198.51.100.2 203.0.113.17 192.0.2.17 26004
deny_tcp 198.51.100.3 203.0.113.17 192.0.2.17 26000
rows "$(printf '%s' "$block" | sed 's/203[.]0[.]113[.]16/203.0.113.32/')" | operator one-to-one-replace "$(operator one-to-one | json_field revision)" >/dev/null
activate
[ "$digest" != "$previous" ] || fail 'Changed mapping retained the prior digest.'
exchange "$lan" "$wan" 198.51.100.2 203.0.113.33 192.0.2.17 26000 198.51.100.2
[ "$(operator rollback "$digest" | json_field active_sha256)" = "$previous" ] || fail 'Mapping rollback failed.'
exchange "$wan" "$lan" 192.0.2.17 198.51.100.2 198.51.100.2 26002 203.0.113.17
before=$(jexec "$router" pfctl -sn)
jexec "$router" pfctl -qd
jexec "$router" pfctl -q -F all
for _ in $(jot 60); do
	jexec "$router" pfctl -si 2>/dev/null | grep -Eq 'current entries[[:space:]]+0([[:space:]]|$)' && break
	sleep .2
done
[ "$(operator recover | json_field active_sha256)" = "$previous" ] || fail '1:1 cold recovery failed.'
[ "$(jexec "$router" pfctl -sn)" = "$before" ] || fail 'Recovered NAT did not match previous native rules.'
exchange "$lan" "$wan" 198.51.100.2 203.0.113.18 192.0.2.18 26000 198.51.100.2
echo 'Passed bidirectional IPv4 host and subnet mapping, explicit filtering, tag preservation, RDR priority, rollback and cold recovery.'
jexec "$router" ifconfig "$inside" inet 192.0.2.19/32 alias
if routing start >/dev/null 2>&1; then fail 'A newly local address inside the saved NAT range still permitted forwarding.'; fi
[ "$(jexec "$router" sysctl -n net.inet.ip.forwarding)" = 0 ] || fail 'Unexpected IPv4 forwarding after address conflict.'
jexec "$router" ifconfig "$inside" inet 192.0.2.19 -alias
routing start >/dev/null
exchange "$lan" "$wan" 198.51.100.2 203.0.113.18 192.0.2.18 26000 198.51.100.2
echo 'Routing refused a newly local translation target and recovered after the address conflict was removed.'
