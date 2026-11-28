#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced after wan-vnet.sh has created a private router root and two peer VNETs.
# shellcheck disable=SC2154,SC2016
[ "$mode" = --ra-lan ] && [ "$store" = /cfg ] && [ -d "$EV" ] || exit 64
inside=$(ifconfig epair create)
if ! ifconfig "$inside" description "$edge"; then ifconfig "$inside" destroy; inside=''; exit 1; fi
lan=fswan_${suffix}_lan
uplink=${inside%a}b
ifconfig "$inside" vnet "$edge"
ifconfig "$uplink" vnet "$lan"
jexec "$edge" ifconfig "$inside" up
jexec "$edge" ifconfig "$inside" inet6 -ifdisabled auto_linklocal
jexec "$edge" ifconfig "$pair" inet6 -ifdisabled auto_linklocal
jexec "$lan" ifconfig "$uplink" up
jexec "$lan" ifconfig "$uplink" inet6 -ifdisabled auto_linklocal accept_rtadv
jexec "$peer" ifconfig "$other" inet6 -ifdisabled auto_linklocal
jexec "$peer" ifconfig "$other" inet6 2001:db8:20::2/64 alias
jexec "$peer" ifconfig lo0 inet6 2001:db8:44::7/128 alias
jexec "$peer" ifconfig lo0 inet6 2001:db8:44::8/128 alias
jexec "$peer" route -n add -inet6 2001:db8:10::/64 2001:db8:20::1
cat >"$jroot/cfg/config.xml" <<XML
<freesense format="2.0"><interfaces><lan><enable/><if>$inside</if></lan><wan><enable/><if>$pair</if></wan></interfaces><firewall>
<rule enabled="true" id="11111111111111111111111111111111" action="pass" family="inet6" source="2001:db8:10::/64" destination="2001:db8:44::7" protocol="icmp" icmp_types="128,129"/>
</firewall></freesense>
XML
cli() { command_name=$1; shift; jexec "$edge" env FREESENSE_CONFIG_DIR=/cfg "/usr/local/sbin/freesense-$command_name" "$@"; }
field() { /usr/local/bin/php -r 'echo json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR)[$argv[1]];' "$1"; }
apply_filter() { digest=$(cli firewall check | field candidate_sha256); cli firewall apply "$digest"; }
cli ipv6 save 2001:db8:10::1/64 2001:db8:20::1/64 2001:db8:20::2
apply_filter
cli ipv6 start
sleep 2
rev=$(cli ra list | field revision)
cli ra save "$rev" unmanaged high 2001:db8:20::53 fd00::53 >"$EV/saved.json"
rev=$(field revision <"$EV/saved.json")
if cli ra apply "$rev"; then fail 'Started before the RA permission was reviewed.'; fi
apply_filter
# A genuine independently owned daemon with advertising disabled must survive the ownership refusal.
cat >"$jroot/var/run/foreign-ra.conf" <<CONF
interface $inside { AdvSendAdvert off; };
CONF
chmod 0600 "$jroot/var/run/foreign-ra.conf"
jexec "$edge" /usr/local/sbin/radvd -C /var/run/foreign-ra.conf -p /var/run/foreign-ra.pid -m syslog
foreign=$(cat "$jroot/var/run/foreign-ra.pid")
if cli ra apply "$rev" >"$EV/foreign.txt" 2>&1; then fail 'Started beside an independently owned radvd.'; fi
grep -F 'Another router advertisement daemon' "$EV/foreign.txt"
jexec "$edge" kill -0 "$foreign"
jexec "$edge" kill -TERM "$foreign"
for _ in $(jot 12); do jexec "$edge" kill -0 "$foreign" 2>/dev/null || break; sleep 1; done
for entry in "$lan:$uplink:lan" "$peer:$other:wan"; do
	jail_name=${entry%%:*}; entry=${entry#*:}; dev=${entry%:*}; side=${entry#*:}
	jexec "$jail_name" /usr/sbin/tcpdump -U -n -p -s 1500 -i "$dev" -w - 'ip6' >"$EV/$side.pcap" 2>"$EV/$side.capture" &
	if [ "$side" = lan ]; then lan_capture=$!; else wan_capture=$!; fi
done
sleep 1
cli ra apply "$rev" >"$EV/active.json"
cli ra status
worker=$(cat "$jroot/var/run/freesense-ra/child.pid")
cli ra apply "$rev"
[ "$worker" = "$(cat "$jroot/var/run/freesense-ra/child.pid")" ] || fail 'Idempotent activation replaced radvd.'
jexec "$edge" ps -p "$worker" -o user= -o comm= >"$EV/worker.txt"
jexec "$edge" pfctl -sr >"$EV/filter.txt"
jexec "$edge" /usr/sbin/ifmcstat -i "$inside" >"$EV/membership.txt"
# The peer can learn SLAAC and routes but all userspace configuration hooks are inert.
jexec "$lan" timeout 20 /sbin/rtsol -i -M /usr/bin/true -O /usr/bin/true -A /usr/bin/true -R /usr/bin/true "$uplink"
for _ in $(jot 16); do
	jexec "$lan" ifconfig "$uplink" | awk '$1=="inet6" && $2~/^2001:db8:10:/ && /autoconf/ && !/tentative/{ok=1} END{exit !ok}' && break
	sleep 1
done
jexec "$lan" ifconfig "$uplink" >"$EV/client-ifconfig.txt"
jexec "$lan" route -n get -inet6 default >"$EV/client-route.txt"
jexec "$lan" ping -6 -n -q -c 2 -t 4 2001:db8:44::7 >"$EV/allowed.txt"
if jexec "$lan" ping -6 -n -q -c 1 -t 2 2001:db8:44::8 >"$EV/denied.txt"; then fail 'Unexpected routed permission.'; fi
cli ra save "$rev" disabled normal >"$EV/disabled.json"
cli ra apply "$(field revision <"$EV/disabled.json")"
sleep 2
if jexec "$lan" route -n get -inet6 default >"$EV/after-stop-route.txt" 2>&1; then fail 'The client retained the withdrawn router.'; fi
rev=$(cli ra list | field revision)
cli ra save "$rev" unmanaged normal >"$EV/resumed.json"
apply_filter
cli ra apply "$(field revision <"$EV/resumed.json")"
old_guard=$(cat "$jroot/var/run/freesense-ra/observer/child.pid")
jexec "$edge" kill -KILL "$old_guard"
for _ in $(jot 6); do
	new_guard=$(cat "$jroot/var/run/freesense-ra/observer/child.pid" 2>/dev/null || true)
	[ -n "$new_guard" ] && [ "$new_guard" != "$old_guard" ] && break
	sleep 1
done
[ -n "$new_guard" ] && [ "$new_guard" != "$old_guard" ] || fail 'The independent observer did not recover.'
printf 'Supervisor restarted readiness observer %s as %s.\n' "$old_guard" "$new_guard" >"$EV/observer.txt"
jexec "$edge" sysctl net.inet6.ip6.forwarding=0
for _ in $(jot 10); do
	[ -e "$jroot/var/run/freesense-ra/child.pid" ] || break
	sleep 1
done
[ ! -e "$jroot/var/run/freesense-ra/child.pid" ] || fail 'The advertiser continued after routing stopped.'
cli ra stop
kill -INT "$lan_capture" "$wan_capture"
wait "$lan_capture"; wait "$wan_capture"
echo 'Scoped LAN SLAAC, routed traffic, grant review, graceful withdrawal and forwarding-loss isolation passed.'
