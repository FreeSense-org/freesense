#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Run only in the designated FreeBSD VNET lab as root.
# RA: sh tests/lab/wan-vnet.sh --ra-lan /verified/radvd-prefix /new/absolute/evidence-directory
# Groups: sh tests/lab/wan-vnet.sh --interface-groups /new/absolute/evidence-directory
# PHP in the two fixed -r arguments owns its dollar-prefixed variables.
# shellcheck disable=SC2016
set -eu
case "$#:$1" in
	1:--wan-vnet|1:--wan-dhcp|1:--wan-observer|1:--wan-lease-return|1:--static-routes-dhcp) ;;
	2:--kea-lan|2:--kea-mappings) kea_prefix=$(realpath "$2"); [ -x "$kea_prefix/sbin/kea-dhcp4" ] && [ -x "$kea_prefix/sbin/kea-lfc" ] || exit 64;;
	2:--interface-groups) ;;
	3:--gateway-monitor|3:--gateway-history|3:--gateway-groups|3:--gateway-rules) monitor_prefix=$(realpath "$2"); [ -x "$monitor_prefix/bin/dpinger" ] || exit 64;;
	3:--ra-lan) ra_prefix=$(realpath "$2"); [ -x "$ra_prefix/sbin/radvd" ] || exit 64;;
	*) exit 64;;
esac
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] && [ "$(sysctl -n security.jail.jailed)" = 0 ] || exit 64
if [ "$1" = --ra-lan ] || [ -n "${monitor_prefix-}" ] || [ "$1" = --interface-groups ]; then
	evidence=${3:-$2}
	case "$evidence" in /*) ;; *) exit 64;; esac
	mkdir -m 0700 "$evidence" || exit 64
	# The selected test writes its captures to this directory.
	# shellcheck disable=SC2034
	EV=$(realpath "$evidence")
fi
component=$(CDPATH='' cd "$(dirname "$0")/../.." && pwd)
umask 077
work=$(mktemp -d /tmp/freesense-wan.XXXXXXXX)
suffix=${work##*.}
edge=fswan_${suffix}_edge
peer=fswan_${suffix}_peer
created=''
pair=''
inside=''
extra_pairs=''
mounts=''
server_pid=''
jroot=$work/root
mode=$1
if [ -n "${monitor_prefix-}" ]; then mode=--ra-lan; fi
if [ "$mode" = --static-routes-dhcp ]; then mode=--wan-dhcp; fi
if [ "$mode" = --kea-mappings ]; then mode=--kea-lan; fi
groups=no
if [ "$mode" = --interface-groups ]; then
	groups=yes
	mode=--wan-observer
fi
lease_return=no
if [ "$mode" = --wan-lease-return ]; then
	# The sourced WAN routing case selects its additional lease checks here.
	# shellcheck disable=SC2034
	lease_return=yes
	mode=--wan-observer
fi
dhcp=no
[ "$mode" = --wan-vnet ] || dhcp=yes
fail() { echo "$*" >&2; exit 1; }
cleanup() {
	result=$?
	trap - EXIT HUP INT TERM
	for name in $created; do jail -f /dev/null -r "$name" || result=1; done
	if [ -n "$server_pid" ]; then wait "$server_pid" 2>/dev/null || true; fi
	unmounted=1
	for path in $mounts; do umount "$path" || { result=1; unmounted=0; }; done
	if [ -d "$jroot" ] && [ "$unmounted" = 1 ]; then
		case "$jroot" in /tmp/freesense-wan.????????/root) rm -rf "$jroot";; *) result=1;; esac
	fi
	for nic in $pair $inside $extra_pairs; do
		if ifconfig "$nic" >"$work/interface" 2>/dev/null; then
			if grep -Fq "description: $edge" "$work/interface"; then ifconfig "$nic" destroy || result=1; else result=1; fi
		fi
	done
	rm -f "$work/interface" "$work/config.xml" "$work/config.lock" "$work/config-history.json" "$work/result" "$work/server.log"
	rm -f "$work/managed-wan.xml"
	rmdir "$work" || result=1
	exit "$result"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
host_routes=$(netstat -rn -f inet)
if [ "$dhcp" = yes ]; then
	for dir in etc/defaults etc/rc.d var/db var/empty var/run var/tmp dev tmp fixture; do mkdir -p "$jroot/$dir"; done
	for path in bin sbin lib libexec usr opt; do
		mkdir -p "$jroot/$path"
		mount -t nullfs -o ro "/$path" "$jroot/$path"
		mounts="$jroot/$path $mounts"
	done
	mount -t nullfs -o ro "$component" "$jroot/fixture"
	mounts="$jroot/fixture $mounts"
	mount -t devfs devfs "$jroot/dev"
	mounts="$jroot/dev $mounts"
	devfs -m "$jroot/dev" rule apply hide
	for node in null zero random urandom bpf 'bpf*'; do devfs -m "$jroot/dev" rule apply path "$node" unhide; done
	for file in rc.subr network.subr services protocols netconfig; do cp "/etc/$file" "$jroot/etc/$file"; done
	cp /etc/defaults/rc.conf "$jroot/etc/defaults/"
	cp /etc/rc.d/dhclient "$jroot/etc/rc.d/"
	cp /var/run/ld-elf.so.hints "$jroot/var/run/"
	printf 'root:*:0:0::0:0:root:/root:/bin/sh\n_dhcp:*:65:65::0:0:DHCP:/var/empty:/usr/sbin/nologin\n' >"$jroot/etc/master.passwd"
	printf 'wheel:*:0:root\n_dhcp:*:65:65:\n' >"$jroot/etc/group"
	pwd_mkdb -p -d "$jroot/etc" "$jroot/etc/master.passwd"
	mkdir -m 0700 "$jroot/cfg"
	if [ "$mode" = --wan-observer ] || [ "$mode" = --kea-lan ] || [ "$mode" = --ra-lan ]; then
		cp /etc/pf.os "$jroot/etc/"
		mkdir "$jroot/upstream" "$jroot/prefix" "$jroot/prefix/etc"
		mount -t nullfs -o ro /usr/local "$jroot/upstream"
		mounts="$jroot/upstream $mounts"
		cp -R "$component/src/usr/local/." "$jroot/prefix/"
		for subtree in lib libexec; do ln -s "/upstream/$subtree" "$jroot/prefix/$subtree"; done
		if [ -n "${monitor_prefix-}" ]; then
			if [ "$1" = --gateway-history ]; then
				mkdir -m 0755 "$jroot/quality"
				install -m 0444 "$monitor_prefix/lib/sqlite3.so" "$monitor_prefix/lib/libsqlite3.so.0" "$jroot/quality/"
				printf 'extension=/quality/sqlite3.so\n' >"$jroot/quality/sqlite.ini"
			fi
			mkdir "$jroot/prefix/bin"
			ln -s /upstream/bin/php "$jroot/prefix/bin/php"
			install -m 0555 "$monitor_prefix/bin/dpinger" "$jroot/prefix/bin/"
		else
			ln -s /upstream/bin "$jroot/prefix/bin"
		fi
		if [ "$mode" = --kea-lan ]; then
			mkdir "$jroot/kea"
			mount -t nullfs -o ro "$kea_prefix" "$jroot/kea"
			mounts="$jroot/kea $mounts"
			install -m 0555 "$kea_prefix/sbin/kea-dhcp4" "$kea_prefix/sbin/kea-lfc" "$jroot/prefix/sbin/"
			chmod 0555 "$jroot/prefix/sbin/freesense-dhcp4" "$jroot/prefix/etc/rc.d/freesense_dhcp4"
		fi
		if [ "$1" = --ra-lan ]; then
			install -m 0555 "$ra_prefix/sbin/radvd" "$jroot/prefix/sbin/radvd"
		fi
		mount -t nullfs -o ro "$jroot/prefix" "$jroot/usr/local"
		mounts="$jroot/usr/local $mounts"
		chmod 0555 "$jroot/prefix/sbin/freesense-routing" "$jroot/prefix/etc/rc.d/freesense_routing"
		devfs -m "$jroot/dev" rule apply path pf unhide
		printf 'freesense_routing_enable="YES"\ngateway_enable="NO"\npf_enable="NO"\n' >"$jroot/etc/rc.conf"
	fi
fi
names="$edge $peer"
if [ "$mode" = --wan-observer ] || [ "$mode" = --ra-lan ]; then names="$names fswan_${suffix}_lan"; fi
if [ "$1" = --gateway-rules ]; then names="$names fswan_${suffix}_alt"; fi
for name in $names; do
	path=/
	if { [ "$dhcp" = yes ] && [ "$name" = "$edge" ]; } || [ "$mode" = --kea-lan ] || [ "$mode" = --ra-lan ]; then path=$jroot; fi
	jail -f /dev/null -c name="$name" path="$path" host.hostname="$name" persist vnet allow.raw_sockets
	created="$name $created"
	[ "$(jexec "$name" sysctl -n security.jail.jailed)" = 1 ] || fail 'Jail isolation failed.'
	jexec "$name" ifconfig lo0 inet 127.0.0.1/8 up
done
pair=$(ifconfig epair create)
if ! ifconfig "$pair" description "$edge"; then ifconfig "$pair" destroy; pair=''; exit 1; fi
other=${pair%a}b
ifconfig "$pair" vnet "$edge"
ifconfig "$other" vnet "$peer"
jexec "$edge" ifconfig "$pair" up
jexec "$peer" ifconfig "$other" inet 198.51.100.1/24 up
jexec "$peer" ifconfig lo0 inet 203.0.113.7/32 alias
store=$work
src=$component
reply="wan $pair 198.51.100.2/29 198.51.100.1"
if [ "$dhcp" = yes ]; then
	store=/cfg
	src=/fixture
	reply="wan $pair DHCP"
fi
start_dhcp_peer() {
	jexec "$peer" /usr/local/bin/php "$component/tests/lab/wan-lease-peer.php" "$@" >"$work/server.log" 2>&1 &
	server_pid=$!
	for _ in 1 2 3 4 5; do grep -q ready "$work/server.log" && break; sleep 1; done
	grep -q ready "$work/server.log" || fail 'Private DHCP fixture did not start.'
}
if [ "$mode" = --wan-dhcp ]; then start_dhcp_peer --single; fi
run_cli() { jexec "$edge" env "FREESENSE_CONFIG_DIR=$store" /usr/local/bin/php "$src/src/usr/local/sbin/freesense-config" "$1"; }
check_ready() {
	jexec "$edge" env "WAN_SOURCE=$src" "WAN_TEST_STORE=$store" /usr/local/bin/php -r '
	require getenv("WAN_SOURCE") . "/src/usr/local/FreeSense/autoload.php";
	$doc = (new FreeSense\Config\ConfigurationStore(getenv("WAN_TEST_STORE")))->document();
	try { FreeSense\Network\Interfaces\WanAddress::assertReady($doc, (new FreeSense\Network\Diagnostics\SnapshotCollector())->collect()->devices); }
	catch (RuntimeException $error) { fwrite(STDERR, $error->getMessage()."\n"); exit(1); }'
}
if [ "$mode" = --kea-lan ]; then
	# shellcheck source=/dev/null
	if [ "$1" = --kea-mappings ]; then
		. "$component/tests/lab/kea-mappings-case.sh"
	else
		. "$component/tests/lab/kea-lan-case.sh"
	fi
	exit 0
fi
if [ "$1" = --gateway-rules ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/gateway-rule-case.sh"
	exit 0
fi
if [ -n "${monitor_prefix-}" ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/gateway-monitor-case.sh"
	exit 0
fi
if [ "$mode" = --ra-lan ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/router-advertisement-case.sh"
	exit 0
fi
if [ "$groups" = yes ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/interface-group-case.sh"
	exit 0
fi
if [ "$mode" = --wan-observer ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/wan-routing-case.sh"
	exit 0
fi
run_cli init
# Drive the actual physical console form callback without modifying an installed file.
jexec "$edge" env "WAN_SOURCE=$src" "WAN_TEST_STORE=$store" "WAN_REPLY=$reply" /usr/local/bin/php -r '
require getenv("WAN_SOURCE") . "/src/usr/local/FreeSense/autoload.php";
$actions = new FreeSense\Console\ConsoleActions(store: new FreeSense\Config\ConfigurationStore(getenv("WAN_TEST_STORE")));
echo $actions->run(2, getenv("WAN_REPLY")), "\n";'
run_cli apply-wan
if [ "$dhcp" = yes ]; then
	for _ in $(jot 35); do
		run_cli apply-wan >"$work/result" && grep -q 'default route observed.' "$work/result" && break
		sleep 1
	done
	cat "$work/server.log" "$work/result"
	grep -q '^ack$' "$work/server.log" || fail 'No synthetic DHCP acknowledgement.'
	grep -q 'default route observed.' "$work/result" || fail 'No usable lease reported.'
fi
jexec "$edge" route -n get -inet default | grep -F 'gateway: 198.51.100.1'
jexec "$edge" route -n get -inet default | grep -F "interface: $pair"
check_ready
echo 'Verified configured uplink against the native forwarding startup gate.'
jexec "$edge" ping -q -c 2 -t 5 203.0.113.7 | grep -F '0.0% packet loss'
run_cli apply-wan
if [ "$1" = --static-routes-dhcp ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/static-route-dhcp.sh"
fi
if [ "$dhcp" = yes ]; then
	[ "$(netstat -rn -f inet)" = "$host_routes" ] || fail 'Host routes changed.'
	echo 'PASS isolated FreeBSD DHCP DISCOVER/OFFER/REQUEST/ACK, verified WAN gateway and off-subnet traffic.'
	exit
fi
jexec "$edge" route -n change -inet default 198.51.100.3 >/dev/null
if run_cli apply-wan >"$work/result" 2>&1; then fail 'Accepted a competing route.'; fi
if check_ready; then fail 'Forwarding gate accepted a competing default route.'; fi
grep -F 'It was preserved.' "$work/result"
jexec "$edge" route -n get -inet default | grep -F 'gateway: 198.51.100.3'
[ "$(netstat -rn -f inet)" = "$host_routes" ] || fail 'Host routes changed.'
echo 'PASS isolated WAN console save, static startup, verified egress, off-subnet traffic, repeat apply and conflicting-route preservation.'
