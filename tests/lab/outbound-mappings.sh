#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Only the three private packet VNETs created by firewall-traffic.sh are used.
# shellcheck disable=SC2154
[ "$1" = --outbound-mappings-lab ] || exit 64
cat >"$work/config.xml" <<CONFIG
<freesense format="2.0"><interfaces>
<lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
<wan><enable/><if>$outside</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan>
</interfaces></freesense>
CONFIG
aliases() { jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-alias" "$@"; }
printf '["192.0.2.2"]\n' | aliases set "$(aliases list | json_field revision)" LocalHost >/dev/null
printf '["28510:28511"]\n' | aliases --ports set "$(aliases --ports list | json_field revision)" LocalServices >/dev/null
operator save "$(operator list | json_field revision)" <<'JSON' >/dev/null
[{"action":"pass","enabled":true,"protocol":"tcp/udp","source":"192.0.2.0/24","destination":"198.51.100.2"},
 {"action":"block","enabled":true,"source":"@LocalHost","destination":"198.51.100.3","tag":"testclass"}]
JSON
rows() {
	one='{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","enabled":true,"action":"no_nat","protocol":"tcp/udp","source":"@LocalHost","destination":"any","destination_port_alias":"LocalServices"}'
	two='{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","enabled":true,"action":"nat","protocol":"tcp/udp","source":"@LocalHost","destination":"198.51.100.2","static_port":true}'
	three='{"id":"cccccccccccccccccccccccccccccccc","enabled":true,"action":"nat","protocol":"tcp/udp","source":"192.0.2.3","destination":"any","destination_port":28512}'
	if [ "$1" = original ]; then printf '[%s,%s,%s]\n' "$one" "$two" "$three"; else printf '[%s,%s,%s]\n' "$two" "$one" "$three"; fi
}
set_rows() { rows "$1" | operator nat-replace "$(operator nat-mappings | json_field revision)" >/dev/null; }
activate() {
	digest=$(operator check | json_field candidate_sha256)
	[ "$(operator apply "$digest" | json_field active_sha256)" = "$digest" ] || fail 'Empty or incorrect outbound readback.'
	[ "$(operator status | json_field active_sha256)" = "$digest" ] || fail 'Unconfirmed outbound generation.'
	echo "Confirmed $phase $digest"
	jexec "$router" pfctl -sn
}
source_port=520
exchange() {
	source_port=$((source_port+1))
	program=$component/tests/lab/outbound-peer.php
	: > "$work/ready"
	jexec "$wan" /usr/local/bin/php "$program" server "$1" "192.0.2.$2" "$source_port" "$3" "$4" >"$work/ready" &
	peer_pid=$!
	for _ in $(jot 40); do grep -qx ready "$work/ready" && break; sleep .05; done
	grep -qx ready "$work/ready" || fail 'WAN application did not bind.'
	jexec "$lan" /usr/local/bin/php "$program" client "$1" "192.0.2.$2" "$source_port" "$3" "$4" || fail "$phase $1 $2 $3 expected $4"
	wait "$peer_pid"
	peer_pid=''
}
set_rows original
for phase in disabled automatic hybrid manual; do
	operator nat-set "$(operator nat | json_field revision)" "$phase" >/dev/null
	activate
	routing start
	for protocol in tcp udp; do
		case "$phase" in
			disabled) first=original; second=original; third=original; fourth=original;;
			automatic) first=remap; second=remap; third=remap; fourth=remap;;
			hybrid) first=original; second=preserve; third=remap; fourth=remap;;
			manual) first=original; second=preserve; third=remap; fourth=original;;
		esac
		exchange "$protocol" 2 28510 "$first"
		exchange "$protocol" 2 28512 "$second"
		exchange "$protocol" 3 28512 "$third"
		exchange "$protocol" 3 28514 "$fourth"
	done
done
previous=$digest
native=$(jexec "$router" pfctl -sn | sha256 -q)
phase=reordered
set_rows reordered
[ "$(operator status | json_field active_sha256)" = "$previous" ] || fail 'A draft reorder altered live translation.'
activate
[ "$previous" != "$digest" ] || fail 'Mapping reordering lost its review digest.'
exchange udp 2 28510 preserve
exchange tcp 2 28511 preserve
[ "$(operator rollback "$digest" | json_field active_sha256)" = "$previous" ] || fail 'Rollback lost translation order.'
exchange udp 2 28510 original
jexec "$router" pfctl -qd
jexec "$router" pfctl -q -F all
for _ in $(jot 60); do jexec "$router" pfctl -si 2>/dev/null | grep -Eq 'current entries[[:space:]]+0([[:space:]]|$)' && break; sleep .2; done
[ "$(operator recover | json_field active_sha256)" = "$previous" ]
[ "$(jexec "$router" pfctl -sn | sha256 -q)" = "$native" ] || fail 'Cold native translation differs.'
exchange tcp 2 28510 original
exchange udp 2 28515 preserve
exchange tcp 3 28514 original
echo 'Passed four outbound NAT modes, exact WAN endpoints, transport source ports, priority, rollback and cold recovery.'
