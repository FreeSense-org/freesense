#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# shellcheck disable=SC2154
[ "$1" = --virtual-ips-lab ] || exit 64
vip() { jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-vip" "$@"; }
forward() { jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-forward" "$@"; }
resolver() { jexec "$router" env FREESENSE_CONFIG_DIR="$work" FREESENSE_RESOLVER_DIR="$work/vip-resolver" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-resolver" "$@"; }
for name in "$lan" "$wan" "$router"; do
	jexec "$name" ifconfig lo0 inet6 -ifdisabled
	jexec "$name" ifconfig lo0 inet6 ::1/128 alias 2>/dev/null || jexec "$name" ifconfig lo0 | grep -q 'inet6 ::1'
done
v6link() {
	jexec "$1" ifconfig "$2" inet6 -ifdisabled auto_linklocal
	jexec "$1" ifconfig "$2" inet6 "$3/64" alias
}
v6link "$router" "$inside" 2001:db8:1::1
v6link "$router" "$outside" 2001:db8:2::1
v6link "$lan" "${inside%a}b" 2001:db8:1::2
v6link "$wan" "${outside%a}b" 2001:db8:2::2
for _ in $(jot 40); do
	if ! jexec "$router" ifconfig -a | grep -q tentative; then break; fi
	sleep .1
done
cat >"$work/config.xml" <<CONFIG
<freesense format="2.0"><interfaces><lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>
<wan><enable/><if>$outside</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6><upstream6>2001:db8:2::2</upstream6></wan></interfaces>
<routing6><enable/></routing6><unbound><enable/><active_interface>lo0,lan</active_interface><hosts><host>alias</host><domain>local.test</domain><ip>192.0.2.20</ip></hosts></unbound></freesense>
CONFIG
lan4='{"id":"aaaaaaabaaaaaaaaaaaaaaaaaaaaaaaa","role":"lan","address":"192.0.2.20"}'
wan4='{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","role":"wan","address":"198.51.100.20","description":"Published services"}'
lan6='{"id":"cccccccccccccccccccccccccccccccc","role":"lan","address":"2001:db8:1::20"}'
wan6='{"id":"dddddddddddddddddddddddddddddddd","role":"wan","address":"2001:db8:2::20"}'
all_rows=$(printf '[%s,%s,%s,%s]' "$lan4" "$wan4" "$lan6" "$wan6")
save_vips() { printf '%s\n' "$1" | vip replace "$(vip list | json_field revision)" | json_field revision; }
apply_vips() { vip apply "$1" | json_field active; }
first=$(save_vips "$all_rows")
active=$(apply_vips "$first")
[ "$(apply_vips "$first")" = "$active" ] || fail 'Repeated alias apply changed generation.'
jexec "$router" /usr/local/bin/php "$component/tests/lab/virtual-ip-http.php" "$component/src/usr/local" "$work"
for name in "$lan" "$wan"; do
	if [ "$name" = "$lan" ]; then ip=192.0.2.20; ip6=2001:db8:1::20; else ip=198.51.100.20; ip6=2001:db8:2::20; fi
	jexec "$name" ping -q -n -c 1 -t 2 "$ip" >/dev/null
	jexec "$name" ping -6 -q -n -c 1 -t 2 "$ip6" >/dev/null
	jexec "$name" arp -an | grep -F "($ip)" | grep -v incomplete
	jexec "$name" ndp -an | grep -F "$ip6 " | grep -v incomplete
done
dns_answer() {
	jexec "$lan" drill -6 alias.local.test A @2001:db8:1::1 | grep -E 'alias.local.test[.][[:space:]]+[0-9]+[[:space:]]+IN[[:space:]]+A[[:space:]]+192[.]0[.]2[.]20'
}
resolver apply
dns_answer
resolver stop
resolver apply
dns_answer
# An unrelated /128 on the same link remains foreign even beside a valid, owned alias.
jexec "$router" ifconfig "$inside" inet6 2001:db8:1::45/128 alias
if resolver check; then fail 'Resolver accepted an unowned extra global address.'; fi
jexec "$router" ifconfig "$inside" inet6 2001:db8:1::45 -alias
resolver check
resolver stop
# A host claiming the requested IPv6 address makes DAD fail. Keep that peer and the confirmed generation intact.
jexec "$lan" ifconfig "${inside%a}b" inet6 2001:db8:1::50/128 alias
for _ in $(jot 40); do jexec "$lan" ifconfig "${inside%a}b" | grep -F '2001:db8:1::50 ' | grep -vq tentative && break; sleep .1; done
duplicate='{"id":"ffffffffffffffffffffffffffffffff","role":"lan","address":"2001:db8:1::50"}'
duplicate_rev=$(save_vips "[$lan4,$wan4,$lan6,$wan6,$duplicate]")
if vip apply "$duplicate_rev"; then fail 'An IPv6 alias owned by a neighboring host passed DAD.'; fi
[ "$(vip status | json_field active)" = "$active" ] || fail 'Duplicate IPv6 alias replaced the confirmed generation.'
! jexec "$router" ifconfig "$inside" | grep -F '2001:db8:1::50 ' || fail 'Duplicate IPv6 alias was left on the router.'
jexec "$lan" ifconfig "${inside%a}b" | grep -F '2001:db8:1::50 '
jexec "$lan" ifconfig "${inside%a}b" inet6 2001:db8:1::50 -alias
jexec "$router" ifconfig "$outside" inet 198.51.100.45/32 alias
foreign='{"id":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","role":"wan","address":"198.51.100.45"}'
if vip apply "$(save_vips "[$lan4,$wan4,$lan6,$wan6,$foreign]")"; then fail 'A foreign virtual address was acquired.'; fi
[ "$(vip status | json_field active)" = "$active" ] || fail 'A failed apply changed ownership.'
jexec "$router" ifconfig "$outside" | grep -F 'inet 198.51.100.45 '
reduced=$(save_vips "[$wan4,$wan6]")
next=$(apply_vips "$reduced")
! jexec "$router" ifconfig "$inside" | grep -F '192.0.2.20 ' || fail 'Withdrawn LAN address is still present.'
[ "$(vip rollback "$next" | json_field active)" = "$active" ] || fail 'Rollback did not recover the original virtual addresses.'
jexec "$router" ifconfig "$outside" | grep -F 'inet 198.51.100.45 '
jexec "$router" ifconfig "$outside" inet 198.51.100.45 -alias
# Replay confirmed addresses independently for both rc phases despite the smaller saved draft.
jexec "$router" ifconfig "$inside" inet 192.0.2.20 -alias
jexec "$router" ifconfig "$inside" inet6 2001:db8:1::20 -alias
vip start4 >/dev/null
jexec "$router" ifconfig "$inside" | grep -F 'inet 192.0.2.20 '
! jexec "$router" ifconfig "$inside" | grep -F 'inet6 2001:db8:1::20 ' || fail 'IPv4 replay restored an IPv6 address.'
vip start6 >/dev/null
jexec "$router" ifconfig "$inside" | grep -F 'inet6 2001:db8:1::20 '
# Two redirects may use the same port on independent public addresses.
save_vips "$all_rows" >/dev/null
maps='[{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","enabled":true,"protocol":"tcp","public_port":26401,"target":"192.0.2.2","target_port":26401},{"id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","enabled":true,"protocol":"tcp","public_vip":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","public_port":26401,"target":"192.0.2.3","target_port":26401}]'
printf '%s\n' "$maps" | forward replace "$(forward list | json_field revision)" >/dev/null
digest=$(operator check | json_field candidate_sha256)
[ "$(operator apply "$digest" | json_field active_sha256)" = "$digest" ] || fail 'PF did not confirm the selected address.'
jexec "$router" pfctl -sn
reader=$component/tests/lab/nat-endpoint.php
port=26420
for dest in 198.51.100.1 198.51.100.20; do
	if [ "$dest" = 198.51.100.1 ]; then host=192.0.2.2; else host=192.0.2.3; fi
	: >"$work/ready"
	port=$((port+1))
	jexec "$lan" /usr/local/bin/php "$reader" server 198.51.100.2 "$host" 26401 "$port" 198.51.100.2 >"$work/ready" &
	peer_pid=$!
	for _ in $(jot 40); do grep -qx ready "$work/ready" && break; sleep .05; done
	grep -qx ready "$work/ready" || fail 'LAN receiver did not bind.'
	jexec "$wan" /usr/local/bin/php "$reader" client 198.51.100.2 "$dest" 26401 "$port" 198.51.100.2
	wait "$peer_pid"; peer_pid=''
done
if printf '[%s,%s]\n' "$lan4" "$lan6" | vip replace "$(vip list | json_field revision)"; then fail 'An address referenced by a saved redirect was deleted.'; fi
printf '[]\n' | forward replace "$(forward list | json_field revision)" >/dev/null
draft=$(save_vips "[$lan4,$lan6]")
if vip apply "$draft"; then fail 'An address referenced by active PF was withdrawn.'; fi
operator apply "$(operator check | json_field candidate_sha256)" >/dev/null
apply_vips "$draft" >/dev/null
jexec "$router" ifconfig "$outside" | grep -F 'inet 198.51.100.1 '
echo 'IP Alias dual-stack neighbor ownership, DNS reapplication, guarded RDR, withdrawal, rollback and separate boot phases passed.'

