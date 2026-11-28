#!/bin/sh
# shellcheck disable=SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# The parent lab created five isolated VNETs, established connectivity and owns cleanup.
operator() {
	jexec "$router" env FREESENSE_CONFIG_DIR="$work" FREESENSE_RESOLVER_DIR="$work/vip-resolver" /usr/local/bin/php "$preview" "$@"
}
dns() {
	jexec "$router" /usr/local/bin/php "$component/tests/lab/hostname-nat-settings.php" "$work" "$1"
	jexec "$router" env FREESENSE_CONFIG_DIR="$work" FREESENSE_RESOLVER_DIR="$work/vip-resolver" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-resolver" apply
}
source_port=530
outbound() {
	program=$component/tests/lab/outbound-peer.php
	source_port=$((source_port+1))
	: >"$work/ready"
	jexec "$wan" /usr/local/bin/php "$program" server "$1" "192.0.2.$2" "$source_port" 28510 "$4" "198.51.100.$3" >"$work/ready" &
	peer_pid=$!
	for _ in $(jot 50); do grep -qx ready "$work/ready" && break; sleep .1; done
	grep -qx ready "$work/ready" || fail 'WAN peer failed to bind.'
	jexec "$lan" /usr/local/bin/php "$program" client "$1" "192.0.2.$2" "$source_port" 28510 "$4" "198.51.100.$3"
	wait "$peer_pid"; peer_pid=''
}
capture() {
	jexec "$router" pfctl -q -sn
	jexec "$router" pfctl -q -sr
	for table in $(jexec "$router" pfctl -q -s Tables | sort); do
		printf '%s\n' "$table"; jexec "$router" pfctl -q -t "$table" -T show
	done
}
set_alias addresses RootName '["remote.nat.test"]'
set_alias addresses Branch '["@RootName"]'
set_alias addresses ClientList '["local.nat.test"]'
set_alias addresses RemoteSite '["upstream.nat.test"]'
operator save "$(operator list | json_field revision)" >/dev/null <<'RULES'
[{"enabled":true,"action":"pass","traffic":"floating","direction":"any","quick":true,"family":"inet","protocol":"udp","source":"127.0.0.1","destination":"127.0.0.1","destination_port":53},
 {"enabled":true,"action":"pass","traffic":"floating","direction":"any","quick":true,"family":"inet","protocol":"udp","source":"127.0.0.1","destination":"127.0.0.1","source_port":53},
 {"enabled":true,"action":"pass","protocol":"tcp/udp","source":"192.0.2.0/24","destination":"198.51.100.0/24"},
 {"enabled":true,"action":"block","protocol":"udp","source":"@Branch","destination":"192.0.2.200","destination_port":65432,"tag":"labmarker"}]
RULES
dns initial
activate; baseline=$digest
forwards replace "$(forwards list | json_field revision)" >/dev/null <<'FORWARDS'
[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","enabled":true,"protocol":"tcp/udp","source":"@Branch","public_port":21510,"target":"192.0.2.2","target_port":31510},
 {"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","enabled":true,"protocol":"tcp/udp","source":"203.0.113.34","public_port":21510,"target":"192.0.2.2","target_port":21510}]
FORWARDS
operator nat-replace "$(operator nat-mappings | json_field revision)" >/dev/null <<'MAPPINGS'
[{"id":"dddddddddddddddddddddddddddddddd","enabled":true,"action":"no_nat","protocol":"tcp/udp","source":"@ClientList","destination":"@RemoteSite","destination_port":28510}]
MAPPINGS
operator nat-set "$(operator nat | json_field revision)" hybrid >/dev/null
activate; first_sha=$digest
routing start
capture >"$EV/initial-pf.txt"
sha256 -q "$work/firewall-generations.json" >"$EV/initial-journal.sha256"
[ "$(jexec "$router" pfctl -q -s Tables | wc -w)" -eq 3 ] || fail 'Unexpected duplicate or missing shared alias table.'
exchange tcp 203.0.113.2 45101 21510 31510
exchange udp 203.0.113.34 45102 21510 21510
exchange udp 203.0.113.35 45103 21510 0
outbound tcp 2 2 original; outbound udp 3 3 remap
dns collision
if operator refresh-hostnames >"$EV/collision.txt" 2>&1; then fail 'A collision changed active translations.'; fi
grep -Fq 'Another forward matches' "$EV/collision.txt" || fail 'Expected a port forward collision.'
sha256 -q "$work/firewall-generations.json" >"$EV/collision-journal.sha256"
cmp "$EV/initial-journal.sha256" "$EV/collision-journal.sha256"
capture >"$EV/collision-pf.txt"; cmp "$EV/initial-pf.txt" "$EV/collision-pf.txt"
[ "$(operator status | json_field active_sha256)" = "$first_sha" ] || fail 'Rejected DNS answer changed confirmation.'
exchange udp 203.0.113.2 45104 21510 31510
outbound udp 2 2 original; outbound tcp 3 3 remap
dns updated
after=$(operator refresh-hostnames | json_field active_sha256); [ "$after" != "$first_sha" ]
capture >"$EV/rebound-pf.txt"
exchange udp 203.0.113.35 45105 21510 31510
exchange tcp 203.0.113.34 45106 21510 21510
exchange udp 203.0.113.2 45107 21510 0
outbound tcp 2 2 remap; outbound udp 3 3 original
outbound udp 3 2 remap; outbound tcp 2 3 remap
[ "$(operator rollback "$after" | json_field active_sha256)" = "$baseline" ] || fail 'Refresh lost the prior operator policy.'
exchange udp 203.0.113.35 45108 21510 0
echo "PASS DNS-driven remote source RDR/filter proof, ordered outbound exemptions, collision atomicity, rebound and rollback."
