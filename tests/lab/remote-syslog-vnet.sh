#!/bin/sh
# shellcheck disable=SC2034
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Exercise two private VNETs with a staged System prefix on the disposable amd64 guest.
set -eu
[ "$#" -eq 3 ] && [ "$1" = --remote-syslog-lab ] && [ "$(uname -sm)" = 'FreeBSD amd64' ] && [ "$(id -u)" = 0 ]
prefix=$(realpath "$2"); mode=$3
case "$mode" in stock|activation) ;; *) exit 64;; esac
fixture=$(realpath "$(dirname "$0")")
test -f "$fixture/remote-syslog-activation.php" && test -f "$prefix/FreeSense/autoload.php"
umask 077
work=$(realpath "$(mktemp -d /tmp/fs-rs-vnet.XXXXXXXX)")
sender=fsrs_src_${work##*.}; peer=fsrs_dst_${work##*.}
source_root=$work/sender; peer_root=$work/peer
mounts=''; edge=''; other=''; source_created=no; peer_created=no
host_receipt() {
	{ ifconfig -l; jls -n name | sort; mount -p | awk '{print $2}' | sort; ps -axo pid,comm | awk '$2=="syslogd"{print}';
	  sha256 -q /etc/rc.d/syslogd /etc/rc.subr /etc/syslog.conf; route -n get -inet default 2>/dev/null || :; pfctl -sr 2>/dev/null || :; } | sha256 -q
}
before=$(host_receipt)
cleanup() {
	rc=$?
	trap - EXIT HUP INT TERM
	if [ "$peer_created" = yes ]; then
		[ "$(jls -j "$peer" -n path)" = "path=$peer_root" ] && jail -f /dev/null -r "$peer" || rc=1
	fi
	if [ "$source_created" = yes ]; then
		[ "$(jls -j "$sender" -n path)" = "path=$source_root" ] && jail -f /dev/null -r "$sender" || rc=1
	fi
	for end in "$edge" "$other"; do
		if [ -n "$end" ] && ifconfig "$end" >"$work/if" 2>/dev/null; then
			grep -Fq "description: $sender" "$work/if" && ifconfig "$end" destroy || rc=1
		fi
	done
	for path in $mounts; do umount "$path" || rc=1; done
	if ! mount -p | awk '{print $2}' | grep -Fq "$work/"; then find "$work" -depth -delete || rc=1; else rc=1; fi
	after=$(host_receipt)
	echo "Host syslogd, rc, PF, routes, interfaces, jails and mount receipt $before -> $after"
	test "$before" = "$after" || rc=1
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/receipts"; touch "$work/receipts/packets"
for root in "$source_root" "$peer_root"; do
	mkdir -p "$root/dev" "$root/tmp" "$root/case" "$root/receipts" "$root/var/run" "$root/var/log" "$root/etc/defaults" "$root/etc/rc.d" "$root/etc/syslog.d" "$root/usr/local/bin"
	for d in bin sbin lib libexec usr/bin usr/lib usr/libdata usr/libexec usr/sbin usr/share usr/local/lib; do
		mkdir -p "$root/$d"
		mount -t nullfs -o ro "/$d" "$root/$d"; mounts="$root/$d $mounts"
	done
	mount -t devfs -o ruleset=4 devfs "$root/dev"; mounts="$root/dev $mounts"
	permission=rw; [ "$root" != "$source_root" ] || permission=ro
	mount -t nullfs -o "$permission" "$work/receipts" "$root/receipts"; mounts="$root/receipts $mounts"
	install -m 0555 "$(realpath /usr/local/bin/php)" "$root/usr/local/bin/php"
	cp /etc/services /etc/protocols "$root/etc/"
	for hints in /var/run/ld-elf*.so.hints; do [ ! -f "$hints" ] || cp "$hints" "$root/var/run/"; done
	printf 'hosts: files\n' >"$root/etc/nsswitch.conf"
	printf '127.0.0.1 localhost\n::1 localhost\n' >"$root/etc/hosts"
	printf 'root:*:0:0::0:0:fixture:/root:/bin/sh\nnobody:*:65534:65534::0:0:fixture:/nonexistent:/usr/sbin/nologin\n' >"$root/etc/master.passwd"
	printf 'wheel:*:0:root\nnobody:*:65534:\n' >"$root/etc/group"
	pwd_mkdb -p -d "$root/etc" "$root/etc/master.passwd"
done
dest=$source_root/usr/local
mkdir -p "$dest/FreeSense" "$dest/etc/syslog.d" "$dest/sbin" "$dest/etc/rc.d" "$dest/etc/rc.conf.d/syslogd"
cp "$prefix/FreeSense/autoload.php" "$dest/FreeSense/"
cp -R "$prefix/FreeSense/lib" "$dest/FreeSense/"
install -m 0644 "$prefix/etc/syslog.d/freesense-filterlog.conf" "$dest/etc/syslog.d/"
if [ "$mode" = activation ]; then
	install -m 0555 "$prefix/sbin/freesense-remote-syslog" "$dest/sbin/"
	install -m 0555 "$prefix/etc/rc.d/freesense_remote_syslog" "$dest/etc/rc.d/"
	install -m 0644 "$prefix/etc/rc.conf.d/syslogd/freesense-remote" "$dest/etc/rc.conf.d/syslogd/"
fi
mkdir -p "$source_root/cf/conf/freesense" "$source_root/var/empty" "$source_root/usr/local/etc/syslog.d"
chmod 0755 "$source_root/usr/local/etc/syslog.d"
cp /etc/rc.d/syslogd "$source_root/etc/rc.d/"
cp /etc/rc.subr "$source_root/etc/"
cp /etc/defaults/rc.conf "$source_root/etc/defaults/"
printf 'syslogd_enable="YES"\n' >"$source_root/etc/rc.conf"
printf '!*\n*.*\t/var/log/appliance.log\ninclude\t/etc/syslog.d\ninclude\t/usr/local/etc/syslog.d\n' >"$source_root/etc/syslog.conf"
touch "$source_root/var/log/appliance.log" "$source_root/var/log/filter.log"
cp "$fixture/remote-syslog-activation.php" "$source_root/case/"
cp "$fixture/remote-syslog-receiver.php" "$peer_root/case/"
jail -f /dev/null -c name="$sender" host.hostname=sender.test path="$source_root" persist vnet
source_created=yes
jail -f /dev/null -c name="$peer" host.hostname=recipient.test path="$peer_root" persist vnet
peer_created=yes
for j in "$sender" "$peer"; do
	jexec "$j" ifconfig lo0 inet 127.0.0.1/8 up
	jexec "$j" ifconfig lo0 inet6 -ifdisabled
	jexec "$j" ifconfig lo0 | grep -q 'inet6 ::1 ' || jexec "$j" ifconfig lo0 inet6 ::1/128 alias
done
edge=$(ifconfig epair create); other=${edge%a}b
ifconfig "$edge" description "$sender"; ifconfig "$other" description "$sender"
ifconfig "$edge" vnet "$sender"; ifconfig "$other" vnet "$peer"
jexec "$sender" ifconfig "$edge" inet 192.0.2.10/24 up; jexec "$peer" ifconfig "$other" inet 192.0.2.20/24 up
jexec "$sender" ifconfig "$edge" inet6 -ifdisabled; jexec "$peer" ifconfig "$other" inet6 -ifdisabled
jexec "$sender" ifconfig "$edge" inet6 2001:db8:54::10/64 alias; jexec "$peer" ifconfig "$other" inet6 2001:db8:54::20/64 alias
for j in "$sender" "$peer"; do
	for attempt in $(jot 100); do jexec "$j" ifconfig -a | grep -q tentative || break; sleep .05; done
	if jexec "$j" route -n get -inet default >/dev/null 2>&1 || jexec "$j" route -n get -inet6 default >/dev/null 2>&1; then exit 1; fi
done
jexec "$peer" /usr/local/bin/php /case/remote-syslog-receiver.php >"$work/peer.log" 2>&1 &
listener=$!
for attempt in $(jot 80); do
	[ ! -f "$work/receipts/ready" ] || break
	if ! kill -0 "$listener"; then cat "$work/peer.log"; exit 1; fi
	sleep .05
done
test -f "$work/receipts/ready"
echo "Stock rc.d/syslogd SHA256 $(sha256 -q "$source_root/etc/rc.d/syslogd")"
jexec "$sender" /usr/local/bin/php /case/remote-syslog-activation.php "$mode" "$edge"
