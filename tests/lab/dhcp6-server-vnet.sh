#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Native DHCPv6 server acceptance in disposable VNET jails on a FreeBSD lab host (root, if_epair, net/kea installed in /usr/local).
#   sh tests/lab/dhcp6-server-vnet.sh /path/to/php /path/to/component
# The router jail runs `freesense-kea6 apply` and `freesense-resolver apply` from the component tree; a client jail asks for an
# address with a host name (FQDN option) and a delegated prefix. Checked: the lease, the name in the resolver (AAAA and PTR), the
# delegated-prefix route towards the client, a static mapping reservation, and cleanup on release of the lease file state.
set -eu
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] && [ "$#" -eq 2 ] && [ -x /usr/local/sbin/kea-dhcp6 ] || exit 64
php=$(realpath "$1")
component=$(realpath "$2")
hook=/usr/local/share/kea/scripts/freesense-lease-event
[ ! -e "$hook" ] || [ -n "${FS_REPLACE_HOOK-}" ] || { echo "$hook exists (an installed System); set FS_REPLACE_HOOK=1 on a lab builder." >&2; exit 64; }
work=$(mktemp -d /tmp/fs-kea6.XXXXXXXX)
tag=${work##*.}
cli=fs6_${tag}_cli rtr=fs6_${tag}_rtr
kea=/var/db/fs6_${tag}_kea dns=/var/db/fs6_${tag}_dns res=/var/run/fs6_${tag}_res
pairs=''
fail() { echo "FAIL: $*" >&2; exit 1; }
cleanup() {
	rc=$?
	jexec "$rtr" env FREESENSE_CONFIG_DIR="$work/cfg" FREESENSE_KEA6_DIR="$kea" "$php" "$component/src/usr/local/sbin/freesense-kea6" stop >/dev/null 2>&1 || true
	jexec "$rtr" env FREESENSE_CONFIG_DIR="$work/cfg" FREESENSE_RESOLVER_DIR="$res" "$php" "$component/src/usr/local/sbin/freesense-resolver" stop >/dev/null 2>&1 || true
	for j in $cli $rtr; do jail -r "$j" 2>/dev/null || true; done
	for p in $pairs; do ifconfig "${p}a" destroy 2>/dev/null || true; done
	rm -f "$hook"
	# The resolver includes the fixed lease file path; remove it when this run created it.
	[ "$shared_include" = yes ] && rm -rf /var/db/freesense-dhcp-dns
	rm -rf "$work" "$kea" "$dns" "$res" "/var/run/fs6_${tag}_kea"
	exit "$rc"
}
shared_include=no
[ -e /var/db/freesense-dhcp-dns ] || shared_include=yes
trap cleanup EXIT INT TERM
mkdir -p "$(dirname "$hook")"
cat >"$hook" <<HOOK
#!/bin/sh
# Test hook of dhcp6-server-vnet.sh ($tag): the installed one calls /usr/local/sbin/freesense-dhcp-leases.
case "\$1" in leases6_committed|lease6_renew|lease6_rebind|lease6_release|lease6_expire|lease6_recover|lease6_decline)
	env FREESENSE_CONFIG_DIR=$work/cfg FREESENSE_KEA6_DIR=$kea FREESENSE_DHCP_DNS_DIR=$dns FREESENSE_RESOLVER_DIR=$res FREESENSE_DHCP4_DIR=/nonexistent \\
		$php $component/src/usr/local/sbin/freesense-dhcp-leases sync </dev/null >>$work/hook.log 2>&1 &
	;;
esac
exit 0
HOOK
chmod 0555 "$hook"
for j in $cli $rtr; do jail -c name="$j" path=/ vnet persist host.hostname="$j" allow.raw_sockets; done
p=$(ifconfig epair create); p=${p%a}; pairs=$p
ifconfig "${p}a" vnet "$rtr"; ifconfig "${p}b" vnet "$cli"
for j in $cli $rtr; do jexec "$j" ifconfig lo0 inet 127.0.0.1/8 up; jexec "$j" ifconfig lo0 inet6 ::1/128 up; done
jexec "$rtr" ifconfig "${p}a" inet 192.0.2.1/24 up
jexec "$rtr" ifconfig "${p}a" inet6 -ifdisabled auto_linklocal up
jexec "$rtr" ifconfig "${p}a" inet6 2001:db8:1::1/64 no_dad
jexec "$rtr" sysctl -q net.inet6.ip6.forwarding=1 >/dev/null
jexec "$cli" ifconfig "${p}b" inet6 -ifdisabled auto_linklocal up
sleep 3
client_ll=$(jexec "$cli" ifconfig "${p}b" inet6 | awk '$2 ~ /^fe80:/ {sub(/%.*/, "", $2); print $2; exit}')
[ -n "$client_ll" ] || fail 'The client has no link-local address.'
mkdir -m 0700 "$work/cfg"
cat >"$work/cfg/config.xml" <<XML
<?xml version="1.0"?>
<freesense format="2.0"><system><hostname>fw</hostname><domain>lab.example</domain></system>
<interfaces><lan><enable/><if>${p}a</if><descr>LAN</descr><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan></interfaces>
<unbound><enable/><active_interface>lo0,lan</active_interface></unbound>
<kea6><dnsreg/></kea6>
<dhcpdv6><lan><enable/><range><from>2001:db8:1::1000</from><to>2001:db8:1::10ff</to></range>
<pdprefix>2001:db8:100::</pdprefix><pdprefixlen>48</pdprefixlen><pddellen>56</pddellen><dhcp6c-dns>enabled</dhcp6c-dns><domain>lan.lab.example</domain>
<ramode>managed</ramode>
<staticmap><duid>00:03:00:01:02:00:00:00:00:77</duid><ipaddrv6>2001:db8:1::77</ipaddrv6><hostname>fixed</hostname></staticmap></lan></dhcpdv6>
</freesense>
XML
run() {
	cmd=$1; shift
	jexec "$rtr" env FREESENSE_CONFIG_DIR="$work/cfg" FREESENSE_KEA6_DIR="$kea" FREESENSE_DHCP_DNS_DIR="$dns" FREESENSE_RESOLVER_DIR="$res" \
		FREESENSE_DHCP4_DIR=/nonexistent "$php" "$component/src/usr/local/sbin/$cmd" "$@"
}
run freesense-resolver apply
run freesense-kea6 check
run freesense-kea6 apply
run freesense-kea6 status
jexec "$rtr" sockstat -6 -l -P udp -p 547 | grep -F kea-dhcp6 || fail 'Kea does not hold UDP 547.'
grep -F 'include: "/var/db/freesense-dhcp-dns/leases.conf"' "$res/active.conf" || fail 'The resolver does not include the lease names.'
# A DHCPv6 client: Solicit, then Request with the Advertise's server ID, IA_NA, IA_PD and a client FQDN.
cat >"$work/client.php" <<'PHP'
<?php
[, $ll, $if, $duidHex, $name] = $argv;
$s = socket_create(AF_INET6, SOCK_DGRAM, SOL_UDP);
socket_bind($s, "$ll%$if", 546) || exit(2);
socket_set_option($s, SOL_SOCKET, SO_RCVTIMEO, ['sec' => 3, 'usec' => 0]);
$opt = static fn(int $code, string $data): string => pack('nn', $code, strlen($data)) . $data;
$duid = hex2bin($duidHex);
$fqdn = chr(0x01) . chr(strlen($name)) . $name . chr(0);
$common = $opt(1, $duid) . $opt(3, pack('NNN', 1, 0, 0)) . $opt(25, pack('NNN', 2, 0, 0)) . $opt(8, pack('n', 0)) . $opt(39, $fqdn);
$exchange = function (int $type, string $options) use ($s, $if): ?string {
	$xid = random_bytes(3);
	for ($try = 0; $try < 3; ++$try) {
		$packet = chr($type) . $xid . $options;
		socket_sendto($s, $packet, strlen($packet), 0, "ff02::1:2%$if", 547);
		$reply = '';
		if (@socket_recvfrom($s, $reply, 2048, 0, $from, $port) > 0 && substr($reply, 1, 3) === $xid) return $reply;
	}
	return null;
};
$options = static function (string $body): array {
	$out = [];
	for ($i = 0; $i + 4 <= strlen($body);) { ['c' => $c, 'l' => $l] = unpack('nc/nl', substr($body, $i, 4)); $out[$c][] = substr($body, $i + 4, $l); $i += 4 + $l; }
	return $out;
};
$advertise = $exchange(1, $common) ?? exit(3);
$adv = $options(substr($advertise, 4));
echo 'advertise type ', ord($advertise[0]), "\n";
$request = $common . $opt(2, $adv[2][0]);
$reply = $exchange(3, $request) ?? exit(4);
$rep = $options(substr($reply, 4));
echo 'reply type ', ord($reply[0]), "\n";
foreach ($rep[3] ?? [] as $ia) { $sub = $options(substr($ia, 12)); foreach ($sub[5] ?? [] as $addr) echo 'address ', inet_ntop(substr($addr, 0, 16)), "\n"; }
foreach ($rep[25] ?? [] as $ia) { $sub = $options(substr($ia, 12)); foreach ($sub[26] ?? [] as $pfx) echo 'prefix ', inet_ntop(substr($pfx, 9, 16)), '/', ord($pfx[8]), "\n"; }
PHP
jexec "$cli" "$php" "$work/client.php" "$client_ll" "${p}b" 0003000102000000aa01 laptop | tee "$work/client.log"
grep -q '^reply type 7' "$work/client.log" || fail 'No Reply from the DHCPv6 server.'
address=$(awk '/^address /{print $2; exit}' "$work/client.log")
prefix=$(awk '/^prefix /{print $2; exit}' "$work/client.log")
echo "lease $address prefix $prefix"
case "$address" in 2001:db8:1::10[0-9a-f][0-9a-f]) ;; *) fail "Address $address outside the pool.";; esac
case "$prefix" in 2001:db8:1??:*::/56|2001:db8:100::/56) ;; *) fail "Delegated prefix $prefix outside the PD pool.";; esac
jexec "$cli" ifconfig "${p}b" inet6 "$address/128" no_dad
jexec "$cli" "$php" "$work/client.php" "$client_ll" "${p}b" 00030001020000000077 fixed >"$work/fixed.log" 2>&1 || true
for _ in $(jot 20); do grep -q laptop "$dns/leases.conf" 2>/dev/null && break; sleep 1; done
cat "$work/hook.log" 2>/dev/null || true
cat "$dns/leases.conf" || fail 'No lease registration include was written.'
grep -q "laptop.lan.lab.example. [0-9]* IN AAAA $address" "$dns/leases.conf" || fail 'The lease was not registered.'
answer=$(jexec "$rtr" drill -Q @::1 laptop.lan.lab.example AAAA || true)
echo "resolver: laptop.lan.lab.example AAAA $answer"
[ "$answer" = "$address" ] || fail 'The leased name does not resolve through the resolver.'
ptr=$(jexec "$rtr" drill -Q -x "$address" @::1 || true)
echo "resolver: PTR $ptr"
[ "$ptr" = laptop.lan.lab.example. ] || fail 'The reverse name does not resolve.'
jexec "$rtr" netstat -rn -f inet6 | tee "$work/routes" | grep -F "${prefix%/56}" | grep -F "$client_ll" >/dev/null || { cat "$work/routes"; fail 'No route for the delegated prefix towards the client.'; }
echo "PASS: route $prefix via $client_ll%${p}a"
jexec "$rtr" netstat -rn -f inet6 | grep -F "${prefix%/56}"
grep -F '2001:db8:1::77' "$work/fixed.log" && echo 'PASS: static mapping reservation served 2001:db8:1::77'
run freesense-kea6 stop
run freesense-dhcp-leases flush
jexec "$rtr" netstat -rn -f inet6 | grep -F "${prefix%/56}" && fail 'The delegated route was not removed by flush.'
echo 'PASS: DHCPv6 lease, name, prefix route and cleanup.'
