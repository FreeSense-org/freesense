#!/bin/sh
# shellcheck disable=SC2034
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Native Services page acceptance inside two private FreeBSD VNETs.
set -eu
[ "$#" = 1 ] && [ "$1" = --private-services-lab ] && [ "$(id -u)" = 0 ] && [ "$(uname -sm)" = 'FreeBSD amd64' ] || exit 64
work=$(pwd -P);case "$work" in /tmp/fs-svcs-test.????????) ;; *) exit 64;;esac
ev=$work/receipts;ra=$work/router;rb=$work/peer;key=${work##*.};a=fssvca_$key;b=fssvcb_$key
test -d "$ev" && test ! -L "$ev" && test -f usr/local/libexec/freesense-daemon-exec && test -d packages
owned=no; ja=no;jb=no; mounts='';edge='';end='';web=''
fingerprint(){
  { ifconfig -l; jls -n name path|sort; mount -p|awk '{print $2}'|sort; kldstat -v |grep -E 'pflog|pf\.ko';
    ps -axo jid,pid,comm|awk '$1==0 && ($3=="syslogd"||$3=="local-unbound"||$3=="kea-dhcp4"||$3=="tcpdump"){print}';
    stat -f '%d:%i:%m:%z' /var/db/pkg/local.sqlite; route -n get -inet default 2>/dev/null||:;pfctl -sr 2>/dev/null||:;
  }|sha256 -q
}
before=$(fingerprint)
cleanup(){
  code=$?;trap - EXIT HUP INT TERM;set +e
  if [ "$jb" = yes ];then [ "$(jls -j "$b" -n path)" = "path=$rb" ] && jail -f /dev/null -r "$b" || code=1;fi
  if [ "$ja" = yes ];then [ "$(jls -j "$a" -n path)" = "path=$ra" ] && jail -f /dev/null -r "$a" || code=1;fi
  [ -z "$web" ] || wait "$web" 2>/dev/null || :
  for nic in $edge $end;do if ifconfig "$nic" >"$work/nic" 2>/dev/null;then grep -Fq "description: $a" "$work/nic" && ifconfig "$nic" destroy || code=1;fi;done
  for p in $mounts;do umount "$p" || code=1;done
  if [ "$owned" = yes ];then kldunload pflog || code=1;fi
  after=$(fingerprint);printf 'Host objects and module state %s -> %s\n' "$before" "$after";[ "$before" = "$after" ] || code=1
  exit "$code"
}
trap cleanup EXIT; trap 'exit 1' INT TERM HUP
if ! kldstat -q -m pflog;then
  module=/boot/kernel/pflog.ko;owner=$(pkg which -q "$module");case "$owner" in FreeBSD-kernel-*) ;; *) exit 1;;esac
  sum=$(pkg query '%Fp %Fs' "$owner"|awk -v f="$module" '$1==f{print $2}')
  test -n "$sum";pkg checksum -c "$sum" "$module" >"$ev/module-verified"
  kldload -n "$module";owned=yes
fi
kldstat -q -m pflog && kldstat -q -m pf
for side in "$ra" "$rb";do
  mkdir -p "$side/dev" "$side/etc" "$side/tmp" "$side/var/run" "$side/usr/local"
  for dir in bin sbin lib libexec usr/bin usr/lib usr/libexec usr/sbin usr/share;do
    mkdir -p "$side/$dir";mount -t nullfs -o ro "/$dir" "$side/$dir";mounts="$side/$dir $mounts"
  done
  mount -t devfs devfs "$side/dev";mounts="$side/dev $mounts"
  devfs -m "$side/dev" rule -s 4 applyset
  cp /etc/protocols /etc/services "$side/etc/"
done
for dev in pf 'bpf*';do devfs -m "$ra/dev" rule apply path "$dev" unhide;done
mkdir -p "$ra/etc/defaults" "$ra/etc/rc.d" "$ra/etc/syslog.d" "$ra/var/empty" "$ra/var/log" "$ra/var/db" "$ra/root" "$ra/cf/conf/freesense"
chmod 0700 "$ra/cf/conf/freesense"
cp /etc/rc.subr /etc/netconfig /etc/syslog.conf /etc/pf.os "$ra/etc/";cp /etc/defaults/rc.conf "$ra/etc/defaults/";cp /etc/rc.d/syslogd "$ra/etc/rc.d/"
cp /var/run/ld-elf.so.hints "$ra/var/run/"
printf 'root:*:0:0::0:0:root:/root:/bin/sh\nunbound:*:59:59::0:0:Unbound:/var/empty:/usr/sbin/nologin\n_pflogd:*:64:64::0:0:PF log:/var/empty:/usr/sbin/nologin\nnobody:*:65534:65534::0:0:nobody:/nonexistent:/usr/sbin/nologin\n' >"$ra/etc/master.passwd"
printf 'wheel:*:0:root\nunbound:*:59:\n_pflogd:*:64:\nnobody:*:65534:\n' >"$ra/etc/group";pwd_mkdb -p -d "$ra/etc" "$ra/etc/master.passwd"
cp -R usr/local/. "$ra/usr/local/"
find "$ra/usr/local" -type d -exec chmod 0755 {} +
find "$ra/usr/local" -type f -exec chmod 0444 {} +
find "$ra/usr/local/sbin" "$ra/usr/local/libexec" "$ra/usr/local/etc/rc.d" -type f -exec chmod 0555 {} +
mkdir -p "$ra/usr/local/bin" "$ra/upstream" "$ra/kea"
mount -t nullfs -o ro /usr/local/lib "$ra/upstream";mounts="$ra/upstream $mounts"
install -m 0555 "$(realpath /usr/local/bin/php)" "$ra/usr/local/bin/php"
for pkgfile in packages/*.pkg;do
  tar -tf "$pkgfile"|awk '/^\/usr\/local\/lib\/lib[^\/]*\.so(\..*)?$/ || /^\/usr\/local\/lib\/kea\/hooks\// || /^\/usr\/local\/sbin\/kea-(dhcp4|lfc)$/' >"$work/members"
  [ ! -s "$work/members" ] || tar -xf "$pkgfile" -C "$ra/kea" -T "$work/members" 2>/dev/null
done
install -m 0555 "$ra/kea/usr/local/sbin/kea-dhcp4" "$ra/kea/usr/local/sbin/kea-lfc" "$ra/usr/local/sbin/"
cp services-operator.php "$ra/fixture.php"
jail -f /dev/null -c name="$a" host.hostname=router.services.test path="$ra" persist vnet;ja=yes
jail -f /dev/null -c name="$b" host.hostname=peer.services.test path="$rb" persist vnet;jb=yes
jexec "$a" /sbin/ldconfig -elf /lib /usr/lib /upstream /kea/usr/local/lib
edge=$(ifconfig epair create);end=${edge%a}b
ifconfig "$edge" description "$a";ifconfig "$end" description "$a"
ifconfig "$edge" vnet "$a";ifconfig "$end" vnet "$b"
for j in "$a" "$b";do jexec "$j" ifconfig lo0 inet 127.0.0.1/8 up;done
jexec "$a" ifconfig "$edge" inet 192.0.2.1/24 up
jexec "$b" ifconfig "$end" inet 192.0.2.2/24 up
for j in "$a" "$b";do if jexec "$j" route -n get default >/dev/null 2>&1;then exit 1;fi;done
router(){ jexec "$a" "$@"; }
form(){ router /usr/local/bin/php -d zend.exception_ignore_args=1 -d display_errors=stderr /fixture.php "$@"; }
control(){ router "/usr/local/sbin/freesense-$1" "$2"; }
form init "$edge"
router /usr/sbin/syslogd -ss
for n in $(jot 30);do [ -S "$ra/var/run/log" ] && break;sleep .05;done
printf 'pass quick on lo0 all\nblock drop in log quick on %s inet proto udp from 192.0.2.2 to 192.0.2.1 port 33911\npass all\n' "$edge" >"$ra/etc/pf.conf"
router pfctl -q -f /etc/pf.conf;router pfctl -qe
router pfctl -sr >"$ev/pf-before"
router /bin/sh /usr/local/sbin/freesense-web 19421 >"$ra/private-web.log" 2>&1 & web=$!
for n in $(jot 60);do grep -Fq 'Development Server' "$ra/private-web.log" && break;sleep .05;done
form permissions >"$ev/permissions.json"
find "$ra/var/run" "$ra/var/db" -name 'freesense-*' |sed "s|^$ra||"|sort >"$ev/pre-read-paths"
form read stopped stopped stopped >"$ev/all-stopped.json"
find "$ra/var/run" "$ra/var/db" -name 'freesense-*' |sed "s|^$ra||"|sort >"$ev/post-read-paths"
cmp "$ev/pre-read-paths" "$ev/post-read-paths"
printf "Fresh service inventory leaves service state paths unchanged.\n"
router env KEA_HOOKS_PATH=/kea/usr/local/lib/kea/hooks /usr/local/bin/php /fixture.php launch-owners >"$ev/owner-start"
form read running running stopped >"$ev/owner-status.json"
router local-unbound-control -c /var/run/freesense-resolver/active.conf get_option identity >"$ev/resolver-readback"
router sockstat -46lq >"$ev/owners"
if grep -Fq ':19422' "$ev/owners";then exit 1;fi
for owner in kea-dhcp4 local-unbound;do
  pid=$(router pgrep -x "$owner");router procstat -f "$pid" >"$ev/$owner-fds"
  if grep -Eq '/tmp/parent-descriptor|:19422' "$ev/$owner-fds";then exit 1;fi
done
poll(){
  printf bounded | jexec "$b" /usr/bin/nc -n -u -w 1 -p "$1" 192.0.2.1 33911 >/dev/null 2>&1 || :
}
wait_log(){
  for n in $(jot 50);do grep -Fq "$1" "$ra/var/log/filter.log" && return; sleep .05;done;return 1
}
owned(){
  for who in decoder capture;do
    pid=$(cat "$ra/var/run/freesense-filterlog/$who/child.pid")
    router ps -o uid= -o pid= -o comm= -p "$pid"|awk 'NF{print;found=1;if($1!=64)wrong=1}END{exit !found||wrong}'
    router procstat -f "$pid" >"$ev/$1-$who-fds"
    if grep -Eq ' T(CP|CP4|CP6) |/cf/conf/freesense/config\.xml' "$ev/$1-$who-fds";then exit 1;fi
  done
}
form start >"$ev/start.json";owned start >"$ev/start-pids"
form read running running running >"$ev/started-inventory.json"
form start >"$ev/repeated.json";owned repeat >"$ev/repeat-pids";cmp "$ev/start-pids" "$ev/repeat-pids"
poll 43911;wait_log 43911
form restart >"$ev/restart.json";owned restart >"$ev/restart-pids"
if cmp -s "$ev/start-pids" "$ev/restart-pids";then exit 1;fi
poll 43912;wait_log 43912
form read running running running >"$ev/restarted-inventory.json"
form stop >"$ev/stop.json";form read running running stopped >"$ev/stopped-inventory.json"
for who in capture decoder;do test ! -f "$ra/var/run/freesense-filterlog/$who/child.pid";done
poll 43913;if grep -Fq 43913 "$ra/var/log/filter.log";then exit 1;fi
cp "$ra/var/log/filter.log" "$ev/records"
control dhcp4 stop >"$ev/kea-stop";control resolver stop >"$ev/unbound-stop"
form read stopped stopped stopped >"$ev/final.json";router pfctl -sr >"$ev/pf-after";cmp "$ev/pf-before" "$ev/pf-after"
echo 'Running and stopped DHCP, resolver and collector status; authenticated start, idempotence, restart, log events and stop passed.'
