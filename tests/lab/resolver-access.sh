# shellcheck disable=SC2034,SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced by resolver.sh only inside its two isolated FreeBSD VNETs.
wanpair=$(ifconfig epair create)
wanpeer=${wanpair%a}b
ifconfig "$wanpair" description "$router"
ifconfig "$wanpair" vnet "$router"
ifconfig "$wanpeer" vnet "$peer"
for role in "$router:$pair" "$router:$wanpair" "$peer:$remote" "$peer:$wanpeer"; do
	jexec "${role%:*}" ifconfig "${role#*:}" inet6 -ifdisabled up
done
jexec "$router" ifconfig lo0 inet6 ::1 prefixlen 128 alias
jexec "$router" ifconfig "$pair" inet6 2001:db8:85::1 prefixlen 64 alias
jexec "$router" ifconfig "$wanpair" inet6 2001:db8:86::1 prefixlen 64 alias
jexec "$peer" ifconfig "$wanpeer" inet6 2001:db8:86::2 prefixlen 64 alias
for last in 2 3 4; do jexec "$peer" ifconfig "$remote" inet6 "2001:db8:85::$last" prefixlen 64 alias; done
for last in 3 4 5 6 7; do jexec "$peer" ifconfig "$remote" inet "192.0.2.$last/32" alias; done
for attempt in $(jot 100); do
	if ! jexec "$router" ifconfig "$pair" | grep -q tentative && ! jexec "$peer" ifconfig "$remote" | grep -q tentative; then break; fi
	sleep .05
done
cat > "$work/settings/config.xml" <<EOF
<freesense format="2.0"><interfaces><lan><enable/><if>$pair</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:85::1</ipaddrv6><subnetv6>64</subnetv6></lan><wan><enable/><if>$wanpair</if><ipaddrv6>2001:db8:86::1</ipaddrv6><subnetv6>64</subnetv6><upstream6>2001:db8:86::2</upstream6></wan></interfaces><routing6><enable/></routing6><unbound><enable/><active_interface>lo0,lan</active_interface><hosts><host>local</host><domain>acl.example</domain><ip>203.0.113.9</ip></hosts><forwarder>192.0.2.2</forwarder></unbound></freesense>
EOF
mkdir "$work/upstream"
cat > "$work/upstream/config.xml" <<EOF
<freesense format="2.0"><interfaces><lan><enable/><if>$remote</if><ipaddr>192.0.2.2</ipaddr><subnet>24</subnet></lan></interfaces><unbound><enable/><active_interface>lo0,lan</active_interface><hosts><host>remote</host><domain>acl-forward.testnet</domain><ip>203.0.113.48</ip></hosts></unbound></freesense>
EOF
upstream() {
	jexec "$peer" env FREESENSE_CONFIG_DIR="$work/upstream" FREESENSE_RESOLVER_DIR="$work/upstream-state" \
		/usr/local/bin/php "$src/usr/local/sbin/freesense-resolver" "$@"
}
manage() { jexec "$router" /usr/local/bin/php "$src/../tests/lab/resolver-access-commands.php" "$src/usr/local" "$work" "$1"; }
query() { jexec "$peer" /usr/local/bin/php "$src/../tests/lab/resolver-access-query.php" "$@"; }
local_query() { jexec "$router" /usr/local/bin/php "$src/../tests/lab/resolver-access-query.php" "$@"; }
upstream apply
command_resolver apply
dns=192.0.2.1
dns6=2001:db8:85::1
localname=local.acl.example
remotehost=remote.acl-forward.testnet
query "$dns" 192.0.2.3 "$localname" rd 0 203.0.113.9
query "$dns" 198.51.100.2 "$localname" rd 5 -
query "$dns6" 2001:db8:85::4 "$localname" rd 0 203.0.113.9
manage initialize
jexec "$router" env FREESENSE_CONFIG_DIR="$work/settings" FREESENSE_RESOLVER_DIR="$work/state" \
	/usr/sbin/daemon -f /bin/sh "$src/usr/local/sbin/freesense-web" 18963
for attempt in $(jot 80); do jexec "$router" nc -z 127.0.0.1 18963 >/dev/null 2>&1 && break; sleep .05; done
manage seed
query "$dns" 192.0.2.2 "$remotehost" rd 0 203.0.113.48
query "$dns" 192.0.2.2 "$remotehost" plain 5 -
query "$dns" 192.0.2.5 "$remotehost" plain 0 203.0.113.48
query "$dns" 192.0.2.3 "$localname" rd drop -
query "$dns" 192.0.2.4 "$localname" rd 5 -
query "$dns" 192.0.2.6 "$localname" rd 0 203.0.113.9
query "$dns" 192.0.2.6 "$remotehost" rd drop -
query "$dns" 192.0.2.7 "$localname" rd 0 203.0.113.9
query "$dns" 192.0.2.7 "$remotehost" rd 5 -
query "$dns6" 2001:db8:85::2 "$localname" rd 0 203.0.113.9
query "$dns6" 2001:db8:85::3 "$localname" rd 5 -
query "$dns" 198.51.100.2 "$localname" rd 5 -
manage advanced
query "$dns6" 2001:db8:85::4 "$localname" rd 0 203.0.113.9
command_resolver apply
query "$dns6" 2001:db8:85::4 "$localname" rd 5 -
local_query 127.0.0.1 127.0.0.1 "$localname" rd 5 -
local_query ::1 ::1 "$localname" rd 5 -
query "$dns6" 2001:db8:85::2 "$localname" rd 0 203.0.113.9
manage loopback
local_query 127.0.0.1 127.0.0.1 "$localname" rd 0 203.0.113.9
local_query ::1 ::1 "$localname" rd 0 203.0.113.9
manage unrelated
query "$dns" 192.0.2.2 "$localname" rd 0 203.0.113.9
command_resolver stop
upstream stop
echo 'Native explicit ACLs, six actions, IPv4/IPv6, advanced automatic-mode withdrawal and scoped activation passed.'

