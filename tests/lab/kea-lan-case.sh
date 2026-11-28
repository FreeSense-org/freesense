#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced by wan-vnet.sh with both VNETs under a disposable root.
# shellcheck disable=SC2154
[ "$mode" = --kea-lan ] && [ "$store" = /cfg ] || exit 64
inside=$(ifconfig epair create)
if ! ifconfig "$inside" description "$edge"; then ifconfig "$inside" destroy; inside=''; exit 1; fi
ifconfig "$inside" vnet "$peer"
jexec "$peer" ifconfig "$inside" inet 192.0.2.33/24 up
settings() {
	cat >"$jroot/cfg/config.xml" <<CONFIG
<freesense format="2.0"><interfaces><lan><enable/><if>$1</if><ipaddr>$2</ipaddr><subnet>24</subnet></lan></interfaces>
<dhcpd><lan><enable/><range><from>$3</from><to>$4</to></range><gateway>$2</gateway><dnsserver>$5</dnsserver><dnsserver>203.0.113.54</dnsserver>
<defaultleasetime>80</defaultleasetime><maxleasetime>120</maxleasetime></lan></dhcpd></freesense>
CONFIG
}
service_cmd() { jexec "$peer" env LD_LIBRARY_PATH=/kea/lib KEA_HOOKS_PATH=/kea/lib/kea/hooks FREESENSE_CONFIG_DIR=/cfg /bin/sh /usr/local/etc/rc.d/freesense_dhcp4 "$@"; }
cli() { jexec "$peer" env LD_LIBRARY_PATH=/kea/lib KEA_HOOKS_PATH=/kea/lib/kea/hooks FREESENSE_CONFIG_DIR=/cfg /usr/local/sbin/freesense-dhcp4 "$@"; }
settings "$other" 198.51.100.1 198.51.100.10 198.51.100.12 198.51.100.53
if service_cmd enabled; then fail 'The fresh DHCPv4 rc service must be disabled.'; fi
printf 'freesense_dhcp4_enable="YES"\n' >>"$jroot/etc/rc.conf"
cli check
service_cmd start
cli status
pid=$(jexec "$peer" pgrep -x kea-dhcp4)
jexec "$peer" netstat -B | awk -v p="$pid" -v dev="$other" '$1==p {print; if($2!=dev) exit 1; seen=1} END{if(!seen) exit 1}'
jexec "$peer" sockstat -46lq -P udp -p 67 | grep -F '198.51.100.1:67'
service_cmd restart
[ "$(jexec "$peer" pgrep -x kea-dhcp4)" = "$pid" ] || fail 'An unchanged DHCP configuration restarted the service.'
jexec "$edge" /usr/bin/install -d -o root -g wheel -m 0755 /var/run/dhclient
jexec "$edge" /sbin/dhclient -b "$pair"
lease="$jroot/var/db/dhclient.leases.$pair"
for _ in $(jot 30); do grep -q 'option domain-name-servers 198.51.100.53,203.0.113.54;' "$lease" 2>/dev/null && break; sleep 1; done
grep -E 'fixed-address 198\.51\.100\.1[012];|option (routers|domain-name-servers)' "$lease"
if ! grep -Fq 'option routers 198.51.100.1;' "$lease" || ! grep -Fq 'option domain-name-servers 198.51.100.53,203.0.113.54;' "$lease"; then
	fail 'The client did not commit the offered options.'
fi
jexec "$edge" route -n get -inet default | grep -F 'gateway: 198.51.100.1'
expiry() { awk '$1=="expire" {value=$0} END{print value}' "$lease"; }
first=$(expiry)
[ -n "$first" ] || fail 'No first lease expiry.'
for _ in $(jot 60); do [ "$(expiry)" != "$first" ] && break; sleep 1; done
[ "$(expiry)" != "$first" ] || fail 'No renewed lease was committed by the FreeBSD client.'
echo "Client renewal changed $first to $(expiry)"
# PHP owns the dollar-prefixed variables below.
# shellcheck disable=SC2016
jexec "$peer" /usr/local/bin/php -r '$s=stream_socket_server("udp://192.0.2.33:67",$n,$e,STREAM_SERVER_BIND); if(!$s) exit(1); touch("/tmp/occupied");sleep(30);' &
# The parent fixture waits after removing the peer jail.
# shellcheck disable=SC2034
server_pid=$!
for _ in $(jot 5); do [ -f "$jroot/tmp/occupied" ] && break; sleep 1; done
[ -f "$jroot/tmp/occupied" ] || fail 'Cannot construct the private conflicting listener.'
settings "$inside" 192.0.2.33 192.0.2.40 192.0.2.45 192.0.2.53
if cli apply >"$work/result" 2>&1; then fail 'The competing DHCP listener was accepted.'; fi
cat "$work/result"
grep -Fq 'confirmed service was restored' "$work/result" || fail 'The previous DHCP service was not restored.'
cli status
jexec "$peer" sockstat -46lq -P udp -p 67 | grep -F '198.51.100.1:67'
test -s "$jroot/var/db/freesense-dhcp4/leases.csv"
echo '<broken' >"$jroot/cfg/config.xml"
service_cmd stop
if cli status; then fail 'A stopped DHCP server reported active.'; fi
test -s "$jroot/var/db/freesense-dhcp4/leases.csv"
[ "$(netstat -rn -f inet)" = "$host_routes" ] || fail 'Host routes changed.'
echo 'PASS LAN-only Kea listener, router/DNS offer, genuine renewal, idempotence, conflict rollback and owned shutdown with persistent leases.'
