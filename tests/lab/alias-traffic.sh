#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run inside the three private VNETs prepared by firewall-traffic.sh.
# shellcheck disable=SC2154
[ "$1" = --alias-lab ] || [ "$1" = --hostname-alias-lab ] || exit 64
left=${inside%a}b
right=${outside%a}b
addr6() {
	jexec "$1" ifconfig "$2" inet6 -ifdisabled
	jexec "$1" ifconfig "$2" inet6 "$3" prefixlen 64
}
addr6 "$router" "$inside" 2001:db8:1::1
addr6 "$router" "$outside" 2001:db8:2::1
addr6 "$lan" "$left" 2001:db8:1::2
addr6 "$lan" "$left" 2001:db8:1::3
addr6 "$wan" "$right" 2001:db8:2::2
jexec "$router" sysctl net.inet6.ip6.forwarding=1
jexec "$lan" route -n add -inet6 2001:db8:2::/64 2001:db8:1::1 >/dev/null
jexec "$wan" route -n add -inet6 2001:db8:1::/64 2001:db8:2::1 >/dev/null
# Keep discovery independent of the alias-only policy under test.
neighbor() {
	mac=$(jexec "$3" ifconfig "$4" | awk '$1=="ether"{print $2}')
	jexec "$1" ndp -s "$2" "$mac"
}
neighbor "$router" 2001:db8:1::2 "$lan" "$left"
neighbor "$router" 2001:db8:1::3 "$lan" "$left"
neighbor "$router" 2001:db8:2::2 "$wan" "$right"
neighbor "$lan" 2001:db8:1::1 "$router" "$inside"
neighbor "$wan" 2001:db8:2::1 "$router" "$outside"
ping6() { jexec "$lan" /sbin/ping -6 -q -n -c 1 -t 2 -S "2001:db8:1::$1" 2001:db8:2::2; }
for _ in $(jot 6); do ping6 2 >/dev/null 2>&1 && ping6 3 >/dev/null 2>&1 && break; sleep 1; done
if ! ping6 2 >/dev/null || ! ping6 3 >/dev/null; then
	fail 'Both IPv6 sources must reach the upstream peer before policy activation.'
fi
catalog() {
	jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-alias" "$@"
}
set_alias() {
	revision=$(catalog list | json_field revision)
	printf '%s\n' "$2" | catalog set "$revision" "$1" >/dev/null
}
confirm() {
	wanted=$(operator check | json_field candidate_sha256)
	actual=$(operator apply "$wanted" | json_field active_sha256)
	[ "$actual" = "$wanted" ] || fail 'The active generation differs from the checked candidate.'
	echo "$wanted"
}
traffic() {
	# Start fresh flows; established PF states have their own expiry.
	jexec "$router" pfctl -F states >/dev/null
	if ! probe "$lan" "192.0.2.$1" 198.51.100.2 >/dev/null || ! ping6 "$1" >/dev/null; then
		fail "Expected both address families to pass for member $1."
	fi
	if probe "$lan" "192.0.2.$2" 198.51.100.2 >/dev/null || ping6 "$2" >/dev/null; then fail "Unexpected pass for nonmember $2."; fi
	echo "IPv4 and IPv6 passed for member $1 and denied for nonmember $2."
}
if [ "$1" = --hostname-alias-lab ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/hostname-alias-case.sh"
	return
fi
cat >"$work/config.xml" <<CONFIG
<freesense format="2.0"><interfaces>
<lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
<wan><enable/><if>$outside</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan>
</interfaces><nat><outbound><mode>automatic</mode></outbound></nat></freesense>
CONFIG
set_alias DeskGroup '["192.0.2.2","2001:db8:1::2"]'
set_alias Workstations '["@DeskGroup"]'
set_alias Services '["198.51.100.0/24","2001:db8:2::/64"]'
revision=$(operator list | json_field revision)
operator save "$revision" >/dev/null <<'RULES'
[{"enabled":true,"action":"pass","source":"@Workstations","destination":"@Services","protocol":"icmp","icmp_types":[8]},
 {"enabled":true,"action":"pass","family":"inet6","source":"@Workstations","destination":"@Services","protocol":"icmp","icmp_types":[128]}]
RULES
# Use three explicitly named generations. A membership-only update changes no filter expression.
first=$(confirm)
nat=$(jexec "$router" pfctl -q -s nat)
echo "$nat" | grep -F "nat on $outside " || fail 'The alias policy did not preserve its automatic outbound IPv4 NAT.'
filter=$(jexec "$router" pfctl -q -s rules | sha256 -q)
tables=$(jexec "$router" pfctl -q -s Tables)
[ "$(echo "$tables" | wc -w)" -eq 2 ] || fail 'The native table set must contain only the two referenced roots.'
traffic 2 3
set_alias DeskGroup '["192.0.2.3","2001:db8:1::3"]'
second=$(confirm)
[ "$first" != "$second" ] && [ "$filter" = "$(jexec "$router" pfctl -q -s rules | sha256 -q)" ] || fail 'Membership was missing from the reviewed digest.'
[ "$nat" = "$(jexec "$router" pfctl -q -s nat)" ] || fail 'A membership-only update altered IPv4 NAT.'
traffic 3 2
[ "$(operator rollback "$second" | json_field active_sha256)" = "$first" ] || fail 'Rollback did not recover the first membership.'
traffic 2 3
revision=$(operator list | json_field revision)
printf '[]\n' | operator save "$revision" >/dev/null
third=$(confirm)
[ -z "$(jexec "$router" pfctl -q -s Tables)" ] || fail 'An unused owned table survived retirement.'
[ "$(operator rollback "$third" | json_field active_sha256)" = "$first" ] || fail 'Rollback failed to restore retired tables.'
traffic 2 3
echo "PASS static aliases, kernel table membership, dual-stack traffic, membership-only apply, retirement and rollback: $first $second $third."
