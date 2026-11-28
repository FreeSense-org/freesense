#!/bin/sh
# shellcheck disable=SC2016
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Independent FIB0s and firewall links in four disposable VNETs.
set -eu
export LC_ALL=C
[ "$#" = 1 ] && [ "$1" = --static-routes-lab ] && [ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] || exit 64
[ "$(sysctl -n security.jail.jailed)" = 0 ] && [ "$(sysctl -n kern.features.vimage)" = 1 ] && kldstat -q -m if_epair || exit 69
component=$(CDPATH='' cd "$(dirname "$0")/../.." && pwd)
umask 077
work=$(mktemp -d /tmp/fs-static-routes.XXXXXXXX)
suffix=${work##*.}
router=fsrt_${suffix}_r
client=fsrt_${suffix}_c
left=fsrt_${suffix}_a
right=fsrt_${suffix}_b
jails=''; pairs=''; pids=''
cleanup() {
	rc=$?
	trap - EXIT INT TERM HUP
	for name in $jails; do jail -f /dev/null -r "$name" || rc=1; done
	for pid in $pids; do wait "$pid" 2>/dev/null || :; done
	for name in $pairs; do
		if ifconfig "$name" >/dev/null 2>&1; then
			if ifconfig "$name" | grep -Fq "description: $router"; then ifconfig "$name" destroy || rc=1; else rc=1; fi
		fi
	done
	find "$work" -depth -delete || rc=1
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
for name in "$router" "$client" "$left" "$right"; do
	jail -f /dev/null -c name="$name" host.hostname="$name" path=/ persist vnet allow.raw_sockets
	jails="$name $jails"
	jexec "$name" ifconfig lo0 inet 127.0.0.1/8 up
	jexec "$name" ifconfig lo0 inet6 -ifdisabled
	jexec "$name" ifconfig lo0 inet6 ::1/128 alias 2>/dev/null || jexec "$name" ifconfig lo0 | grep -q 'inet6 ::1'
done
pair() {
	first=$(ifconfig epair create)
	if ! ifconfig "$first" description "$router"; then ifconfig "$first" destroy; exit 1; fi
	pairs="$first $pairs"; second=${first%a}b
	ifconfig "$first" vnet "$router"; ifconfig "$second" vnet "$1"
	jexec "$router" ifconfig "$first" inet "$2.1/24" up
	jexec "$1" ifconfig "$second" inet "$2.2/24" up
	for name in "$router" "$1"; do
		dev=$first; ip=1
		if [ "$name" != "$router" ]; then dev=$second; ip=2; fi
		jexec "$name" ifconfig "$dev" inet6 -ifdisabled auto_linklocal
		jexec "$name" ifconfig "$dev" inet6 "$3::$ip/64" alias
	done
}
pair "$client" 192.0.2 2001:db8:1; lan_if=$first
pair "$left" 198.51.100 2001:db8:2; wan_if=$first; wan_peer=$second
pair "$right" 203.0.113 2001:db8:3; opt_if=$first
remote4=10.66.72.10; remote6=2001:db8:99::10
for name in "$left" "$right"; do
	jexec "$name" ifconfig lo0 inet "$remote4/32" alias
	jexec "$name" ifconfig lo0 inet6 "$remote6/128" alias
	if [ "$name" = "$left" ]; then hop=198.51.100.1; v6hop=2001:db8:2::1; else hop=203.0.113.1; v6hop=2001:db8:3::1; fi
	jexec "$name" route -n add -inet -net 192.0.2.0/24 "$hop" >/dev/null
	jexec "$name" route -n add -inet6 -net 2001:db8:1::/64 "$v6hop" >/dev/null
done
jexec "$left" ifconfig "$wan_peer" inet6 fe80::2/64 alias
# The same link-local literal on another interface has an independent scope.
jexec "$router" ifconfig "$opt_if" inet6 fe80::2/64 alias
jexec "$router" sysctl net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1 >/dev/null
jexec "$client" route add -inet default 192.0.2.1 >/dev/null
jexec "$client" route add -inet6 default 2001:db8:1::1 >/dev/null
jexec "$router" route add -inet default 198.51.100.9 >/dev/null
jexec "$router" route add -inet6 default 2001:db8:2::9 >/dev/null
for _ in $(jot 40); do
	if ! jexec "$router" ifconfig -a | grep -q tentative && ! jexec "$left" ifconfig -a | grep -q tentative; then break; fi
	sleep .1
done
cat >"$work/config.xml" <<CONFIG
<freesense format="2.0"><interfaces>
<lan><enable/><if>$lan_if</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>
<wan><enable/><if>$wan_if</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.9</upstream4><ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6><upstream6>2001:db8:2::9</upstream6></wan>
<opt1><enable/><if>$opt_if</if><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></opt1></interfaces><routing6><enable/></routing6></freesense>
CONFIG
tool() { jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-static-routes" "$@"; }
field() { /usr/local/bin/php -r 'echo json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR)[$argv[1]];' "$1"; }
rev() { tool list | field revision; }
save() { printf '%s\n' "$3" | tool "$1" "$(rev)" ${2:+"$2"} | field id; }
apply() { tool apply "$(rev)" "$1" | field active; }
positive() { jexec "$client" /usr/local/bin/php "$component/tests/lab/static-route-peer.php" client "$1" "$2"; }
denied() {
	rc=0; positive "$1" wan || rc=$?
	[ "$rc" = 2 ] || { echo "Destination $1 was reachable or returned an unexpected reply." >&2; exit 1; }
}
serve() {
	jexec "$1" /usr/local/bin/php "$component/tests/lab/static-route-peer.php" server "$2" "$3" >"$work/peer-$3-$4" &
	pids="$! $pids"
	for _ in $(jot 40); do grep -qx ready "$work/peer-$3-$4" && return; sleep .05; done
	exit 1
}
for name in "$left" "$right"; do
	label=wan; [ "$name" = "$left" ] || label=opt1
	serve "$name" "$remote4" "$label" v4
	serve "$name" "$remote6" "$label" v6
done
defaults() {
	jexec "$router" route -n get -inet default | awk '/gateway:|interface:/'
	jexec "$router" route -n get -inet6 default | awk '/gateway:|interface:/'
}
defaults >"$work/defaults"
left_id=$(save save-gateway '' '{"name":"UpstreamA","role":"wan","address":"198.51.100.2","enabled":true}')
right_id=$(save save-gateway '' '{"name":"UpstreamB","role":"opt1","address":"203.0.113.2","enabled":true}')
link_id=$(save save-gateway '' '{"name":"LinkLocal","role":"wan","address":"fe80::2","enabled":true}')
row4() { printf '{"enabled":true,"destination":"10.66.72.0/26","gateway":"%s"}' "$1"; }
row6=$(printf '{"enabled":true,"destination":"%s/128","gateway":"%s"}' "$remote6" "$link_id")
r4=$(save save-route '' "$(row4 "$left_id")")
save save-route '' "$row6" >/dev/null
if tool apply "$(rev)" routes; then echo 'Unreviewed named gateways were accepted.' >&2; exit 1; fi
apply gateways >/dev/null
denied "$remote4"
first=$(apply routes)
jexec "$router" /usr/local/bin/php "$component/tests/lab/static-routing-http.php" "$component/src/usr/local" "$work"
positive "$remote4" wan; positive "$remote6" wan
draft_gateway=$(save save-gateway '' '{"name":"DraftGateway","role":"wan","address":"198.51.100.3","enabled":true}')
disabled_route=$(save save-route '' "$(printf '{"enabled":false,"destination":"10.66.73.0/24","gateway":"%s"}' "$draft_gateway")")
if tool apply "$(rev)" routes; then echo 'A disabled route approved an unrelated gateway draft.' >&2; exit 1; fi
[ "$(tool status | field active)" = "$first" ] || exit 1
tool remove-route "$(rev)" "$disabled_route" >/dev/null
tool remove-gateway "$(rev)" "$draft_gateway" >/dev/null
jexec "$router" route -n get -inet "$remote4" | grep -F 'PROTO2,PROTO1'
jexec "$router" route -n get -inet6 "$remote6" | grep -F "fe80::2%$wan_if"
# An unpublished route is never activated by a gateway-only review.
save save-route "$r4" "$(row4 "$right_id")" >/dev/null
[ "$(apply gateways)" = "$first" ] || exit 1
positive "$remote4" wan
second=$(apply routes)
tool status
jexec "$router" route -n get -inet "$remote4"
positive "$remote4" opt1; positive "$remote6" wan
if tool rollback "$second" gateways; then echo 'Gateway-only restore changed static route definitions.' >&2; exit 1; fi
[ "$(tool rollback "$second" routes | field active)" = "$first" ] || exit 1
positive "$remote4" wan
# Recovery after loss of kernel entries uses the confirmed generation while the alternate remains a draft.
jexec "$router" route -n delete -inet -net 10.66.72.0/26 198.51.100.2 >/dev/null
jexec "$router" route -n delete -inet6 -host "$remote6" "fe80::2%$wan_if" >/dev/null
tool start >/dev/null
positive "$remote4" wan; positive "$remote6" wan
# A matching tuple installed by another owner, without both private marking flags, cannot be taken over.
jexec "$router" route -n delete -inet -net 10.66.72.0/26 198.51.100.2 >/dev/null
jexec "$router" route -n add -inet -net 10.66.72.0/26 198.51.100.2 >/dev/null
if tool apply "$(rev)" routes; then echo 'Foreign exact next hop was overwritten.' >&2; exit 1; fi
positive "$remote4" wan; positive "$remote6" wan
jexec "$router" route -n delete -inet -net 10.66.72.0/26 198.51.100.2 >/dev/null
tool start >/dev/null
tool remove-route "$(rev)" "$r4" >/dev/null
apply routes >/dev/null
denied "$remote4"; positive "$remote6" wan
defaults | cmp - "$work/defaults"
echo 'Scoped IPv4 and IPv6 gateway approval, static RIB updates, actual transit, prior-generation replay, foreign ownership and preserving both defaults passed.'
