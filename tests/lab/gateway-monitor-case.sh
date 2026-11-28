#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced from wan-vnet.sh with a private appliance root and signed dpinger.
# shellcheck disable=SC2154,SC2016
[ "$store" = /cfg ] && [ -d "$EV" ] || exit 64
inside=$(ifconfig epair create)
if ! ifconfig "$inside" description "$edge"; then ifconfig "$inside" destroy; inside=''; exit 1; fi
lan=fswan_${suffix}_lan
uplink=${inside%a}b
ifconfig "$inside" vnet "$edge"; ifconfig "$uplink" vnet "$lan"
jexec "$edge" ifconfig "$inside" inet 192.0.2.1/24 up
jexec "$lan" ifconfig "$uplink" inet 192.0.2.2/24 up
jexec "$edge" ifconfig "$pair" inet 198.51.100.2/24 up
jexec "$peer" ifconfig "$other" inet 198.51.100.3/32 alias
jexec "$peer" ifconfig "$other" inet 198.51.100.77/32 alias
printf 'block in quick on %s inet proto icmp to 198.51.100.77\npass all\n' "$other" | jexec "$peer" pfctl -f -
jexec "$peer" pfctl -e >/dev/null
jexec "$edge" ifconfig "$inside" inet6 -ifdisabled auto_linklocal
jexec "$edge" ifconfig "$pair" inet6 -ifdisabled auto_linklocal
jexec "$peer" ifconfig "$other" inet6 -ifdisabled auto_linklocal
jexec "$edge" ifconfig "$inside" inet6 2001:db8:1::1/64 alias
jexec "$edge" ifconfig "$pair" inet6 2001:db8:2::1/64 alias
jexec "$peer" ifconfig "$other" inet6 2001:db8:2::2/64 alias
jexec "$peer" ifconfig "$other" inet6 fe80::5/64 alias
jexec "$edge" route -n add -inet default 198.51.100.1 >/dev/null
jexec "$edge" route -n add -inet6 default "fe80::5%$pair" >/dev/null
for _ in $(jot 25); do jexec "$edge" ifconfig -a | grep -q tentative || break; sleep .2; done
cat >"$jroot/cfg/config.xml" <<XML
<freesense format="2.0"><interfaces>
<lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>
<wan><enable/><if>$pair</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4><ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6><upstream6>fe80::5</upstream6></wan></interfaces><routing6><enable/></routing6><firewall>
<rule id="11111111111111111111111111111111" enabled="true" action="pass" traffic="floating" interfaces="wan" direction="out" quick="true" family="inet" protocol="icmp" source="198.51.100.2" destination="198.51.100.0/24" icmp_types="8"/>
<rule id="22222222222222222222222222222222" enabled="true" action="pass" traffic="floating" interfaces="wan" direction="out" quick="true" family="inet6" protocol="icmp" source="any" destination="any" icmp_types="128"/>
</firewall></freesense>
XML
cli() { command_name=$1; shift; jexec "$edge" env FREESENSE_CONFIG_DIR=/cfg "/usr/local/sbin/freesense-$command_name" "$@"; }
field() { /usr/local/bin/php -r 'echo json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR)[$argv[1]];' "$1"; }
revision() { cli static-routes list | field revision; }
save() { printf '%s\n' "$1" | cli static-routes save-gateway "$(revision)" ${2:+"$2"} | field id; }
state() { cli gateway-monitor status | /usr/local/bin/php -r 'foreach(json_decode(stream_get_contents(STDIN),true)["gateways"] as $r) if($r["id"]===$argv[1]) echo $r["state"];' "$1"; }
expect() {
	for _ in $(jot 18); do [ "$(state "$1")" = "$2" ] && return; sleep 1; done
	cli gateway-monitor status; fail "Gateway $1 did not become $2."
}
right='{"name":"AdditionalWAN","role":"wan","address":"198.51.100.3","enabled":true'
named=$(save "$right}")
dead=$(save '{"name":"NoEcho","role":"wan","address":"198.51.100.77","enabled":true}')
cli static-routes apply "$(revision)" gateways >/dev/null
cli firewall apply "$(cli firewall check | field candidate_sha256)"
# The system default policy owns ND. The fixture explicitly permits its local HTTP test and operator-approved echo.
fp() { jexec "$edge" pfctl -sr 2>/dev/null; jexec "$edge" route -n get -inet default | awk '/gateway:|interface:/'; jexec "$edge" route -n get -inet6 default | awk '/gateway:|interface:/'; }
fp >"$EV/before"
jexec "$edge" /usr/local/bin/dpinger -S -B 127.0.0.1 -i independent -p /var/run/independent-probe.pid -r 1000 -R -o /var/run/independent-report 127.0.0.1
foreign=$(cat "$jroot/var/run/independent-probe.pid")
cli gateway-monitor start
expect wan4 online; expect wan6 online; expect "$named" online; expect "$dead" down
cli gateway-monitor status >"$EV/status.json"
rc=0; jexec "$peer" timeout 3 tcpdump -n -p -U -s 128 -i "$other" -w - 'icmp or icmp6' >"$EV/echo.pcap" 2>"$EV/capture.txt" || rc=$?
[ "$rc" = 0 ] || [ "$rc" = 124 ] || fail 'Cannot capture gateway probes on the peer link.'
tcpdump -nn -r "$EV/echo.pcap" >"$EV/wire.txt" 2>/dev/null
grep -E '198\.51\.100\.2 > 198\.51\.100\.(1|3): ICMP echo request' "$EV/wire.txt" >/dev/null
grep -F '198.51.100.2 > 198.51.100.77: ICMP echo request' "$EV/wire.txt" >/dev/null
source6=$(jexec "$edge" ifconfig "$pair" | awk '$1=="inet6" && $2~/^fe80:/ {sub(/%.*/,"",$2); print $2; exit}')
grep -F "$source6 > fe80::5: ICMP6, echo request" "$EV/wire.txt" >/dev/null
# The ManagementRouter fixture contacts a loopback listener in this jail. Only this fixture grants loopback.
jexec "$edge" pfctl -sr >"$EV/active-rules"
cli firewall preview-saved >"$EV/approved.pf"
awk '/^block (drop )?all$/ {print "pass quick on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 flags any no state"; added++} {print} END {exit added!=1}' "$EV/approved.pf" >"$EV/http.pf"
jexec "$edge" pfctl -R -N -o none -f - <"$EV/http.pf"
if [ "$1" = --gateway-history ]; then
	quality() { jexec "$edge" env LD_LIBRARY_PATH=/quality PHP_INI_SCAN_DIR=/quality FREESENSE_CONFIG_DIR=/cfg "$@"; }
	tick() { previous=$(($(date +%s)/60)); while [ "$(($(date +%s)/60))" -le "$previous" ]; do sleep 1; done; }
	record_quality() { quality /usr/local/sbin/freesense-gateway-monitor record; }
	record_quality
	tick
	record_quality
	quality /usr/local/bin/php /fixture/tests/lab/gateway-status-http.php /usr/local /cfg "$named" online history
elif [ "$1" = --gateway-groups ]; then
	jexec "$edge" /usr/local/bin/php /fixture/tests/lab/gateway-status-http.php /usr/local /cfg "$named" online groups
else
	jexec "$edge" /usr/local/bin/php /fixture/tests/lab/gateway-status-http.php /usr/local /cfg "$named" online
fi
jexec "$edge" pfctl -R -N -o none -f - <"$EV/approved.pf"
save "$right,\"monitor_disabled\":true}" "$named" >/dev/null
expect "$named" online
cli static-routes apply "$(revision)" gateways >/dev/null
expect "$named" disabled
if [ "$1" = --gateway-history ]; then
	tick
	record_quality
	quality /usr/local/bin/php /fixture/tests/lab/gateway-quality-read.php "$named" >"$EV/history.json"
fi
save "$right,\"monitor_disabled\":false}" "$named" >/dev/null
cli static-routes apply "$(revision)" gateways >/dev/null
expect "$named" online
observer=$(cat "$jroot/var/run/freesense-gateway-monitor/child.pid")
cli gateway-monitor start
[ "$(cat "$jroot/var/run/freesense-gateway-monitor/child.pid")" = "$observer" ] || fail 'Repeat start replaced the observer.'
jexec "$edge" kill -KILL "$observer"
for _ in $(jot 6); do
	now=$(cat "$jroot/var/run/freesense-gateway-monitor/child.pid" 2>/dev/null || :)
	[ -n "$now" ] && [ "$now" != "$observer" ] && break; sleep 1
done
[ -n "$now" ] && [ "$now" != "$observer" ] || fail 'The gateway observer did not recover.'
expect "$named" online
if [ "$1" = --gateway-history ]; then
	quality /usr/local/bin/php /fixture/tests/lab/gateway-quality-read.php "$named" >/dev/null
	echo 'History survived the probe supervisor restart and preserved the approved opt-out gap.'
fi
cli gateway-monitor stop
expect "$named" unavailable
jexec "$edge" kill -0 "$foreign" || fail 'Stopping the owned monitor killed an independently launched probe.'
jexec "$edge" kill -TERM "$foreign"
for _ in $(jot 6); do jexec "$edge" pgrep -x dpinger >/dev/null || break; sleep 1; done
if jexec "$edge" pgrep -x dpinger >/dev/null; then fail 'Orphaned native echo workers after stop.'; fi
fp >"$EV/after"
cmp "$EV/after" "$EV/before"
echo 'Online IPv4, scoped IPv6, unreachable peer, approved disable/resume, isolated status access, observer recovery and clean shutdown passed.'
