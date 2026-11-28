#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced after dual-stack routing controls in the three private VNETs.
# shellcheck disable=SC2154
[ "$1" = --port-alias-lab ] || exit 64
ev=$(realpath "$2")
transport_test=$component/tests/lab/transport.php
capture_pids=''
finish_captures() {
	for pid in $capture_pids; do kill -INT "$pid" 2>/dev/null || :; done
	for pid in $capture_pids; do wait "$pid" || :; done
	capture_pids=''
}
alias_cleanup() {
	exit_status=$?
	finish_captures
	set +e
	(exit "$exit_status")
	cleanup
}
trap alias_cleanup EXIT
start_capture() {
	jexec "$1" tcpdump -p -n --immediate-mode -U -s 192 -i "$2" -w "$ev/$3.pcap" 'tcp or udp' >"$ev/$3.tap" 2>&1 &
	capture_pids="$! $capture_pids"
	for _ in $(jot 40); do grep -q 'listening on' "$ev/$3.tap" && return 0; sleep .1; done
	fail "Could not start $3 capture."
}
catalog() {
	jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-alias" --ports "$@"
}
set_alias() {
	rev=$(catalog list | json_field revision)
	printf '%s\n' "$2" | catalog set "$rev" "$1" >"$ev/$phase-$1.json"
}
activate() {
	digest=$(operator check | json_field candidate_sha256)
	[ "$(operator apply "$digest" | json_field active_sha256)" = "$digest" ] || fail 'Unexpected active digest.'
	[ "$(operator status | json_field active_sha256)" = "$digest" ] || fail 'Unconfirmed active digest.'
	operator preview-saved >"$ev/$phase.pf"
	jexec "$router" pfctl -sr >"$ev/$phase.native"
	printf '%s %s\n' "$phase" "$digest" >>"$ev/generations.txt"
}
exchange() {
	origin=$1
	source_port=$2
	dest_port=$3
	wanted=$4
	if [ "$family" = inet ]; then source_ip=192.0.2.$origin; dest_ip=198.51.100.2
	else source_ip=2001:db8:1::$origin; dest_ip=2001:db8:2::2; fi
	# Bind a real WAN listener even for adjacent ports expected to be denied.
	id="$phase-$family-$proto-$source_port-$dest_port"
	jexec "$wan" /usr/local/bin/php "$transport_test" serve "$proto" "$source_ip" "$source_port" "$dest_port" >"$ev/$id.ready" &
	peer_pid=$!
	for _ in $(jot 40); do grep -q '^ready$' "$ev/$id.ready" && break; sleep .05; done
	grep -q '^ready$' "$ev/$id.ready" || fail "WAN listener failed for $id."
	client=0
	jexec "$lan" /usr/local/bin/php "$transport_test" client "$proto" "$source_ip" "$source_port" "$dest_port" || client=$?
	server=0
	wait "$peer_pid" || server=$?
	peer_pid=''
	if [ "$proto" = tcp ] && [ "$client" = 2 ]; then
		jexec "$lan" /usr/sbin/tcpdrop "$source_ip" "$source_port" "$dest_ip" "$dest_port" >/dev/null 2>&1 || :
	fi
	printf '%s %s %s %s %s %s %s %s %s %s\n' "$phase" "$family" "$proto" "$source_ip" "$source_port" "$dest_ip" "$dest_port" "$wanted" "$client" "$server" >>"$ev/exchanges.txt"
	[ "$client" = "$wanted" ] && [ "$server" = "$wanted" ] || fail "Port alias exchange $id failed (client $client, server $server, expected $wanted)."
}
matrix() {
	for family in inet inet6; do
		for proto in tcp udp; do
			case "$phase" in
				first)
					exchange 2 27010 27100 0
					exchange 2 27102 27013 0
					exchange 2 27011 27012 0
					exchange 2 27009 27013 2
					exchange 2 27014 27101 2
					exchange 2 27100 27009 2
					exchange 2 27101 27014 2
					;;
				changed)
					exchange 3 27020 27100 0
					exchange 3 27102 27023 0
					exchange 3 27013 27101 2
					exchange 3 27101 27010 2
					;;
				rollback)
					exchange 2 27012 27102 0
					exchange 2 27021 27101 2
					;;
				cold)
					exchange 2 27013 27011 0
					exchange 2 27022 27102 2
					;;
			esac
		done
	done
}
cat >"$work/config.xml" <<CONFIG
<freesense format="2.0"><interfaces>
<lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
<wan><enable/><if>$outside</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan>
</interfaces></freesense>
CONFIG
start_capture "$lan" "$left" lan
start_capture "$wan" "$right" wan
phase=first
set_alias LeafPorts '["27010:27011","27012:27013"]'
set_alias ParentPorts '["@LeafPorts","27100:27102"]'
set_alias RootPorts '["@ParentPorts"]'
rev=$(catalog list | json_field revision)
for invalid in 0 65536; do
	if printf '["%s"]\n' "$invalid" | catalog set "$rev" RefusedPorts >"$ev/invalid-$invalid.log" 2>&1; then fail "Accepted invalid member $invalid."; fi
	[ "$(catalog list | json_field revision)" = "$rev" ] || fail 'Invalid membership changed the catalog.'
done
operator save "$(operator list | json_field revision)" >"$ev/rules-saved.json" <<'JSON'
[{"action":"pass","enabled":true,"family":"inet","protocol":"tcp/udp","source":"192.0.2.0/24","destination":"198.51.100.2","source_port_alias":"RootPorts","destination_port_alias":"RootPorts"},
 {"action":"pass","enabled":true,"family":"inet6","protocol":"tcp/udp","source":"2001:db8:1::/64","destination":"2001:db8:2::2","source_port_alias":"RootPorts","destination_port_alias":"RootPorts"}]
JSON
activate
first=$digest
matrix
phase=changed
set_alias LeafPorts '["27020:27021","27022:27023"]'
operator list >"$ev/rules-after-edit.json"
# Saving a new catalog must never silently switch the running policy.
[ "$(operator status | json_field active_sha256)" = "$first" ] || fail 'Catalog save changed active PF.'
activate
[ "$digest" != "$first" ] || fail 'Nested port changes did not alter the reviewed digest.'
if cmp -s "$ev/first.native" "$ev/changed.native"; then fail 'Nested port edits did not change native filter expressions.'; fi
matrix
phase=rollback
[ "$(operator rollback "$digest" | json_field active_sha256)" = "$first" ] || fail 'Rollback lost the preceding port set.'
jexec "$router" pfctl -sr >"$ev/rollback.native"
cmp "$ev/rollback.native" "$ev/first.native"
matrix
phase=cold
jexec "$router" pfctl -qd
jexec "$router" pfctl -q -F all
for _ in $(jot 60); do jexec "$router" pfctl -si 2>/dev/null | grep -Eq 'current entries[[:space:]]+0([[:space:]]|$)' && break; sleep .2; done
[ "$(operator recover | json_field active_sha256)" = "$first" ] || fail 'Cold recovery lost the approved alias snapshot.'
[ "$(operator status | json_field active_sha256)" = "$first" ] || fail 'Cold readback differs from the restored digest.'
jexec "$router" pfctl -sr >"$ev/cold.native"
cmp "$ev/cold.native" "$ev/first.native"
matrix
finish_captures
echo 'Passed 60 nested port alias exchanges across IPv4 and IPv6, confirmed edits, rollback and cold recovery.'
