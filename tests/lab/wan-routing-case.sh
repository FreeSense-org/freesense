#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced by wan-vnet.sh only after constructing the isolated fixture root.
# shellcheck disable=SC2154,SC2016
[ "$mode" = --wan-observer ] && [ "$store" = /cfg ] || exit 64
inside=$(ifconfig epair create)
if ! ifconfig "$inside" description "$edge"; then ifconfig "$inside" destroy; inside=''; exit 1; fi
lan=fswan_${suffix}_lan
uplink=${inside%a}b
ifconfig "$inside" vnet "$edge"
ifconfig "$uplink" vnet "$lan"
jexec "$edge" ifconfig "$inside" inet 192.0.2.1/24 up
jexec "$lan" ifconfig "$uplink" inet 192.0.2.2/24 up
jexec "$lan" route -n add default 192.0.2.1 >/dev/null
jexec "$peer" route -n add 192.0.2.0/24 198.51.100.2 >/dev/null
cat >"$jroot/cfg/config.xml" <<CONFIG
<freesense format="2.0"><interfaces>
<lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
<wan><enable/><if>$pair</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>
</interfaces><firewall><rule id="11111111111111111111111111111111" enabled="true" action="pass" source="192.0.2.0/24" destination="any"/></firewall></freesense>
CONFIG
firewall() { jexec "$edge" env FREESENSE_CONFIG_DIR=/cfg /usr/local/bin/php /usr/local/sbin/freesense-firewall "$@"; }
routing_service() { jexec "$edge" env FREESENSE_CONFIG_DIR=/cfg /bin/sh /usr/local/etc/rc.d/freesense_routing "$@"; }
wait_forward() {
	for _ in $(jot 18); do
		[ "$(jexec "$edge" sysctl -n net.inet.ip.forwarding)" = "$1" ] && return 0
		sleep 1
	done
	echo "Did not reach forwarding=$1." >&2
	cat "$work/server.log" >&2 || true
	jexec "$edge" ifconfig "$pair" >&2
	jexec "$edge" netstat -rn -f inet >&2
	jexec "$edge" ps -axo pid,ppid,comm,args | grep -E 'dhclient|freesense-routing' >&2
	routing_service owner || true
	routing_service status || true

	return 1
}
digest=$(firewall check | /usr/local/bin/php -r 'echo json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR)["candidate_sha256"];')
firewall apply "$digest" >/dev/null
saved=$(sha256 -q "$jroot/cfg/config.xml")
generation=$(sha256 -q "$jroot/cfg/firewall-generations.json")
run_cli apply-wan
if routing_service start; then fail 'Unexpected forwarding before the first lease.'; fi
wait_forward 0
[ -f "$jroot/var/run/freesense-routing-supervisor.pid" ] || fail 'No observer was armed after the initial refusal.'
start_dhcp_peer --renewal
wait_forward 1
cat "$work/server.log"
grep -q '^ack$' "$work/server.log" || fail 'No DHCP acknowledgement.'
jexec "$lan" ping -q -c 2 -t 5 203.0.113.7 | grep -F '0.0% packet loss'
for _ in $(jot 35); do grep -q '^renewal ack$' "$work/server.log" && break; sleep 1; done
grep -F 'renewal ack' "$work/server.log" || fail 'No renewal from the leased client address.'
renewed() {
	jexec "$edge" awk '/^lease [{]/ {duration=""} $1=="option" && $2=="dhcp-lease-time" {duration=$3}
		END {exit duration!="900;"}' "/var/db/dhclient.leases.$pair"
}
for _ in $(jot 8); do renewed && break; sleep 1; done
renewed || fail 'The client did not commit the longer renewed lease.'
echo 'The FreeBSD client committed the 900-second renewal after its initial 40-second lease.'
wait_forward 1
if [ "$lease_return" = yes ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/wan-lease-return.sh"
	exit 0
fi
supervisor=$(cat "$jroot/var/run/freesense-routing-supervisor.pid")
routing_service start
[ "$(cat "$jroot/var/run/freesense-routing-supervisor.pid")" = "$supervisor" ] || fail 'Repeated startup replaced the observer.'
jexec "$edge" route -n change default 198.51.100.3 >/dev/null
wait_forward 0
jexec "$edge" route -n change default 198.51.100.1 >/dev/null
wait_forward 1
printf 'freesense_routing_enable="NO"\n' >"$jroot/etc/rc.conf"
wait_forward 0
printf 'freesense_routing_enable="YES"\n' >"$jroot/etc/rc.conf"
wait_forward 1
routing_service stop
wait_forward 0
sleep 6
wait_forward 0
[ ! -e "$jroot/var/run/freesense-routing-supervisor.pid" ] && [ ! -e "$jroot/var/run/freesense-routing-child.pid" ] || fail 'Stop left a managed observer.'
routing_service start
wait_forward 1
# Simulate switching the saved WAN to static while it still has the same live address and route.
routing_service stop
run_cli backup >"$work/managed-wan.xml"
sed 's|<ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4>|<ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4>|' \
	"$work/managed-wan.xml" | run_cli restore
if jexec "$edge" env FREESENSE_CONFIG_DIR=/cfg /usr/local/sbin/freesense-routing start >"$work/result" 2>&1; then
	fail 'Routing used a confirmed DHCP exception for an uplink now configured as static.'
fi
grep -F 'Assigned interfaces differ from the confirmed firewall policy.' "$work/result"
wait_forward 0
run_cli restore <"$work/managed-wan.xml"
rm "$work/managed-wan.xml"
routing_service start
wait_forward 1
jexec "$edge" pfctl -d
jexec "$edge" pfctl -f /dev/null
wait_forward 0
sleep 6
jexec "$edge" pfctl -s info | grep -F 'Status: Disabled'
[ -z "$(jexec "$edge" pfctl -sr)" ] || fail 'A lease observation rewrote the native PF policy.'
# Model a cold, empty kernel after proving that the observer left disabled PF alone.
jexec "$edge" pfctl -F states
for _ in $(jot 15); do
	[ "$(jexec "$edge" pfctl -si | awk '$1 == "current" && $2 == "entries" {print $3}')" = 0 ] && break
	sleep 1
done
jexec "$edge" pfctl -si | grep 'current entries'
firewall recover >/dev/null
wait_forward 1
jexec "$edge" ifconfig "$pair" down
wait_forward 0
routing_service stop
[ "$(sha256 -q "$jroot/cfg/config.xml")" = "$saved" ] && [ "$(sha256 -q "$jroot/cfg/firewall-generations.json")" = "$generation" ] ||
	fail 'A lease observation changed the configuration or confirmed firewall journal.'
[ "$(netstat -rn -f inet)" = "$host_routes" ] || fail 'Host routes changed.'
echo 'PASS stock DHCP acquisition after refusal, real renewal, routed traffic, conflicting gateway and ownership refusal, explicit stop and WAN link loss.'
