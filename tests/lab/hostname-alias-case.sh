#!/bin/sh
# shellcheck disable=SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Called only after the isolated three-jail dual-stack lab and reachability controls are ready.
operator() {
	jexec "$router" env FREESENSE_CONFIG_DIR="$work" FREESENSE_RESOLVER_DIR="$work/vip-resolver" FREESENSE_ALIAS_RESOLVER_DIR="$work/alias-timer" /usr/local/bin/php "$preview" "$@"
}
resolver() {
	jexec "$router" env FREESENSE_CONFIG_DIR="$work" FREESENSE_RESOLVER_DIR="$work/vip-resolver" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-resolver" "$@"
}
rules() {
	revision=$(operator list | json_field revision)
	operator save "$revision" >/dev/null <<RULES
[{"enabled":true,"action":"pass","traffic":"floating","direction":"any","quick":true,"family":"inet","protocol":"udp","source":"127.0.0.1","destination":"127.0.0.1","destination_port":53},
 {"enabled":true,"action":"pass","traffic":"floating","direction":"any","quick":true,"family":"inet","protocol":"udp","source":"127.0.0.1","destination":"127.0.0.1","source_port":53}$1]
RULES
}
cat >"$work/config.xml" <<CONFIG
<freesense format="2.0"><interfaces>
<lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
<wan><enable/><if>$outside</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan>
</interfaces><nat><outbound><mode>automatic</mode></outbound></nat><unbound><enable/><active_interface>lo0</active_interface>
<hosts><host>branch</host><domain>vpn.test</domain><ip>192.0.2.2,2001:db8:1::2</ip></hosts></unbound></freesense>
CONFIG
rules ''
baseline=$(confirm)
resolver apply
set_alias Branch '["branch.vpn.test"]'
set_alias Workstations '["@Branch"]'
set_alias Services '["198.51.100.0/24","2001:db8:2::/64"]'
rules ',{"enabled":true,"action":"pass","source":"@Workstations","destination":"@Services","protocol":"icmp","icmp_types":[8]},
 {"enabled":true,"action":"pass","family":"inet6","source":"@Workstations","destination":"@Services","protocol":"icmp","icmp_types":[128]}'
first=$(confirm)
traffic 2 3
[ "$(operator poll-hostnames | json_field active_sha256)" = "$first" ] || fail 'A timer poll with identical answers changed approval.'
operator poll-hostnames | /usr/local/bin/php -r 'exit(json_decode(stream_get_contents(STDIN),true)["active_sha256"] === null ? 0 : 1);'
# Update both genuine answers through the managed resolver; the firewall draft is deliberately changed separately.
jexec "$router" /usr/local/bin/php "$component/tests/lab/hostname-alias-settings.php" "$work" update
resolver apply
rules ''
for rr in A AAAA; do jexec "$router" /bin/timeout 3 /usr/bin/drill -4 branch.vpn.test. "$rr" @127.0.0.1; done
# Exercise the installed cron verb at a 1-second interval. Leave enough time in its real minute.
while [ "$(( $(date +%s) % 60 ))" -ge 52 ]; do sleep 1; done
operator schedule-hostnames >/dev/null &
schedule_pid=$!
for _ in $(jot 30); do
	updated=$(operator status | json_field active_sha256)
	[ "$updated" != "$first" ] && break
	sleep .2
done
[ "$updated" != "$first" ] || fail 'Reducing the System interval did not refresh the previously approved policy.'
traffic 3 2
operator status
checked=$(cat "$work/alias-timer/last-check")
for _ in $(jot 30); do
	[ "$(cat "$work/alias-timer/last-check")" != "$checked" ] && break
	sleep .2
done
[ "$(cat "$work/alias-timer/last-check")" != "$checked" ] || fail 'The scheduled sub-minute resolver did not tick again.'
jexec "$router" /usr/local/bin/php "$component/tests/lab/hostname-alias-settings.php" "$work" slow
wait "$schedule_pid"
resolver stop
[ "$(operator refresh-hostnames | json_field active_sha256)" = "$updated" ] || fail 'Resolver loss changed approved members.'
traffic 3 2
jexec "$router" pfctl -qd
jexec "$router" pfctl -q -F all
for _ in $(jot 60); do
	jexec "$router" pfctl -si 2>/dev/null | grep -Eq 'current entries[[:space:]]+0([[:space:]]|$)' && break
	sleep .2
done
[ "$(operator recover | json_field active_sha256)" = "$updated" ] || fail 'A cold filter failed to recover the last approved DNS addresses.'
traffic 3 2
[ "$(operator rollback "$updated" | json_field active_sha256)" = "$baseline" ] || fail 'DNS refresh changed the prior operator generation.'
[ -z "$(jexec "$router" pfctl -q -s Tables)" ] || fail 'Rollback failed to retire hostname tables.'
echo "PASS managed dual-stack DNS, nested filter tables, System timer, isolated draft, offline and cold recovery, operator rollback: $baseline $first $updated"
