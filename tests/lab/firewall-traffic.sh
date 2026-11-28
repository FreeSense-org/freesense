#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# An explicit, root-only FreeBSD lab test. No networks are bridged to the host.
set -eu
export LC_ALL=C
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin
export PATH

fail() { echo "$*" >&2; exit 1; }
# Packet evidence modes require a new absolute output directory.
if [ "${1:-}" = --floating-lab ] || [ "${1:-}" = --port-alias-lab ]; then
	[ "$#" = 2 ] || fail "Supply the lab mode and an absolute path for new evidence."
	case "$2" in /*) ;; *) fail "Supply an absolute evidence path.";; esac
else
	[ "$#" = 1 ] || fail "Choose one firewall VNET lab mode."
fi
case "$1" in
	--vnet-lab|--pf-runtime-lab|--transport-lab|--ipv6-lab|--logging-lab|--static-ipv6-lab|--alias-lab|--hostname-alias-lab|--pf-tables-lab|--port-forward-lab|--forward-alias-lab|--hostname-nat-lab|--outbound-mappings-lab|--one-to-one-lab|--virtual-ips-lab|--floating-lab|--port-alias-lab) ;;
	*) fail "Usage: sh firewall-traffic.sh --vnet-lab|--pf-runtime-lab|--transport-lab|--ipv6-lab|--logging-lab|--static-ipv6-lab|--alias-lab|--hostname-alias-lab|--pf-tables-lab|--port-forward-lab or --forward-alias-lab or --outbound-mappings-lab or --floating-lab|--port-alias-lab /absolute/new-evidence-directory" ;;
esac
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] || fail "Requires a root FreeBSD lab session."
[ "$(sysctl -n security.jail.jailed)" = 0 ] && [ "$(sysctl -n kern.features.vimage)" = 1 ] ||
	fail "Requires a host with VNET jails."
kldstat -q -m pf && kldstat -q -m if_epair && [ -c /dev/pf ] ||
	fail "Load pf and if_epair on the designated lab host before running."
component=$(CDPATH='' cd "$(dirname "$0")/../.." && pwd)
preview=$component/src/usr/local/sbin/freesense-firewall
[ -r "$preview" ] && [ -x /usr/local/bin/php ] || fail "Requires the System source tree and PHP 8.6."
umask 077
if [ "$1" = --floating-lab ] || [ "$1" = --port-alias-lab ]; then
	mkdir -m 0700 "$2" || fail "The evidence directory must be new."
fi
work=$(mktemp -d /tmp/freesense-pf.XXXXXXXX)
suffix=${work##*.}
router=fspt_${suffix}_router
lan=fspt_${suffix}_lan
wan=fspt_${suffix}_wan
created_jails=''
created_pairs=''
peer_pid=''
cleanup() {
	result=$?
	trap - EXIT INT HUP TERM
	if [ -n "$peer_pid" ]; then
		wait "$peer_pid" 2>/dev/null || true
	fi
	if [ -d "$work/vip-resolver" ]; then
		jexec "$router" env FREESENSE_CONFIG_DIR="$work" FREESENSE_RESOLVER_DIR="$work/vip-resolver" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-resolver" stop >/dev/null || result=1
		find "$work/vip-resolver" -depth -delete || result=1
	fi
	# Destroy marked pairs in their owning VNET before asynchronous FreeBSD jail destruction.
	# TCP TIME_WAIT may otherwise keep one endpoint in a dying jail for tens of seconds.
	for pair_name in $created_pairs; do
		for owner in "$router" "$wan"; do
			if jexec "$owner" ifconfig "$pair_name" >"$work/interface" 2>/dev/null &&
			    grep -Fqx "	description: $router" "$work/interface"; then
				jexec "$owner" ifconfig "$pair_name" destroy || result=1
				break
			fi
		done
	done
	for name in $created_jails; do
		jail -f /dev/null -r "$name" || result=1
	done
	for name in $created_pairs; do
		if ifconfig "$name" > "$work/interface" 2>/dev/null; then
			if grep -Fq "description: $router" "$work/interface"; then
				ifconfig "$name" destroy || result=1
			else
				echo "Could not establish ownership of returned epair $name." >&2
				result=1
			fi
		fi
	done
	rm -f "$work/interface" "$work/config.xml" "$work/config-history.json" "$work/ready" "$work/config.lock" "$work/firewall-generations.json" "$work/good.xml" "$work/good-journal"
	if [ -d "$work/alias-timer" ]; then
		rm -f "$work/alias-timer/last-check"
		rmdir "$work/alias-timer" || result=1
	fi
	rm -f "$work/pflog-capture" "$work/virtual-ip-ownership.json"
	rmdir "$work" || result=1
	exit "$result"
}
trap cleanup EXIT
trap 'exit 1' INT HUP TERM

for name in "$router" "$lan" "$wan"; do
	# Only fixed lab binaries run in these network-only jails. No daemons are started.
	jail -f /dev/null -c name="$name" host.hostname="$name" path=/ persist vnet allow.raw_sockets
	created_jails="$name $created_jails"
	[ "$(jexec "$name" sysctl -n security.jail.jailed)" = 1 ] || fail "Could not confirm jail isolation."
	jexec "$name" ifconfig lo0 inet 127.0.0.1/8 up
done

pair() {
	first=$(ifconfig epair create)
	if ! ifconfig "$first" description "$router"; then
		ifconfig "$first" destroy
		fail "Could not mark the new epair for teardown."
	fi
	created_pairs="$first $created_pairs"
	second=${first%a}b
	ifconfig "$first" vnet "$router"
	ifconfig "$second" vnet "$1"
	jexec "$router" ifconfig "$first" inet "$2" up
	jexec "$1" ifconfig "$second" inet "$3" up
}
pair "$lan" 192.0.2.1/24 192.0.2.2/24
inside=$first
jexec "$lan" ifconfig "$second" inet 192.0.2.3/32 alias
pair "$wan" 198.51.100.1/24 198.51.100.2/24
outside=$first
jexec "$wan" ifconfig "$second" inet 198.51.100.3/32 alias
jexec "$lan" route add -net 198.51.100.0/24 192.0.2.1 >/dev/null
jexec "$wan" route add -net 192.0.2.0/24 198.51.100.1 >/dev/null
jexec "$router" sysctl net.inet.ip.forwarding=1 >/dev/null

probe() { jexec "$1" ping -n -q -c 1 -t 2 -S "$2" "$3"; }
deny() {
	if probe "$1" "$2" "$3" >/dev/null; then
		fail "A connection expected to be denied succeeded."
	else
		[ "$?" = 2 ] || fail "The denial probe failed to send."
	fi
}
packets() {
	jexec "$router" pfctl -vvsr | awk -v number="@$1" '
		/^@/ { selected = ($1 == number) }
		selected && /Packets:/ {
			for (i = 1; i < NF; i++) if ($i == "Packets:") { print $(i + 1); found = 1; exit }
		}
		END { if (!found) exit 1 }
	'
}

routing() {
	jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-routing" "$@"
}
operator() {
	jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$preview" "$@"
}
# shellcheck disable=SC2016
json_field() {
	/usr/local/bin/php -r '$value = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR)[$argv[1]]; if (!is_string($value)) exit(1); echo $value;' "$1"
}
candidate() {
	cat > "$work/config.xml" <<CONFIG
<freesense format="2.0">
 <interfaces>
  <lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
  <wan><enable/><if>$outside</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan>
 </interfaces>
 <firewall>
  <rule id="11111111111111111111111111111111" enabled="true" action="block" source="192.0.2.3" destination="any"/>
  <rule id="22222222222222222222222222222222" enabled="true" action="pass" source="192.0.2.0/24" destination="198.51.100.0/24"/>
  <rule id="33333333333333333333333333333333" enabled="true" action="pass" source="192.0.2.2" destination="192.0.2.1"/>
 </firewall>
 $1
</freesense>
CONFIG
	checked=$(operator check)
	digest=$(echo "$checked" | json_field candidate_sha256)
	applied=$(operator apply "$digest")
	[ "$(echo "$applied" | json_field active_sha256)" = "$digest" ] || fail "CLI did not confirm activation."
	[ "$(operator status | json_field active_sha256)" = "$digest" ] || fail "Status did not confirm the kernel policy."
}

# Read the actual source address at the WAN application and carry it back over the connection.
# PHP owns the dollar-prefixed variable names in the two embedded programs.
# shellcheck disable=SC2016
tcp_source() {
	rm -f "$work/ready"
	jexec "$wan" /usr/local/bin/php -r '
		$server = stream_socket_server("tcp://198.51.100.2:18081");
		if (!$server || !touch($argv[1])) exit(1);
		$client = stream_socket_accept($server, 8, $peer);
		if (!$client) exit(2);
		if (fwrite($client, $peer . "\n") !== strlen($peer) + 1) exit(3);
	' "$work/ready" &
	peer_pid=$!
	tries=0
	while [ ! -f "$work/ready" ] && [ "$tries" -lt 50 ]; do sleep 0.1; tries=$((tries + 1)); done
	[ -f "$work/ready" ] || fail "The WAN test peer did not start."
	observed=$(jexec "$lan" /usr/local/bin/php -r '
		$context = stream_context_create(["socket" => ["bindto" => "192.0.2.2:" . $argv[1]]]);
		$socket = stream_socket_client("tcp://198.51.100.2:18081", $error, $detail, 3, STREAM_CLIENT_CONNECT, $context);
		if (!$socket) exit(1);
		stream_set_timeout($socket, 3);
		$reply = fgets($socket, 64);
		if ($reply === false) exit(2);
		echo trim($reply);
	' "$2")
	wait "$peer_pid"
	peer_pid=''
	[ "${observed%:*}" = "$1" ] || fail "The WAN application saw $observed instead of $1."
	port=${observed##*:}
	if [ "$1" = 192.0.2.2 ]; then
		[ "$port" = "$2" ] || fail "The source port changed with outbound NAT disabled."
	else
		[ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || fail "NAT did not remap the privileged source port."
	fi
	echo "WAN TCP peer observed $observed and returned it over the same connection."
}

# Prove routing for every source before attributing any rejected probe to PF.
probe "$lan" 192.0.2.2 198.51.100.2 >/dev/null
probe "$lan" 192.0.2.3 198.51.100.2 >/dev/null
probe "$wan" 198.51.100.3 192.0.2.2 >/dev/null
probe "$router" 198.51.100.1 198.51.100.2 >/dev/null
echo "LAN, WAN and router-originated controls all responded before PF."
if [ "$1" = --virtual-ips-lab ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/virtual-ips.sh"
	exit 0
fi
if [ "$1" = --one-to-one-lab ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/one-to-one.sh"
	exit 0
fi
if [ "$1" = --outbound-mappings-lab ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/outbound-mappings.sh"
	exit 0
fi
if [ "$1" = --forward-alias-lab ] || [ "$1" = --hostname-nat-lab ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/forward-alias.sh"
	exit 0
fi
if [ "$1" = --port-forward-lab ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/port-forward.sh"
	exit 0
fi
if [ "$1" = --alias-lab ] || [ "$1" = --hostname-alias-lab ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/alias-traffic.sh"
	exit 0
fi
if [ "$1" = --pf-tables-lab ]; then
	worker="$component/tests/lab/pf-tables.php"
	jexec "$router" /usr/local/bin/php "$worker" bootstrap "$inside" "$work"
	probe "$lan" 192.0.2.2 192.0.2.1 >/dev/null || fail "The confirmed alias policy did not admit the peer echo."
	jexec "$router" /usr/local/bin/php "$worker" retire "$inside" "$work"
	exit 0
fi

if [ "$1" = --static-ipv6-lab ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/static-ipv6.sh"
	exit 0
fi
if [ "$1" = --ipv6-lab ] || [ "$1" = --logging-lab ] || [ "$1" = --floating-lab ] || [ "$1" = --port-alias-lab ]; then
	# shellcheck source=/dev/null
	. "$component/tests/lab/firewall-ipv6.sh"
	exit 0
fi
if [ "$1" = --transport-lab ]; then
	/usr/local/bin/php "$component/tests/lab/transport.php" suite "$router" "$lan" "$wan" "$inside"
	exit 0
fi
if [ "$1" = --pf-runtime-lab ]; then
	worker="$component/tests/lab/pf-runtime.php"
	jexec "$router" /usr/local/bin/php "$worker" bootstrap "$inside" "$outside"
	probe "$lan" 192.0.2.2 192.0.2.1 >/dev/null
	jexec "$router" /usr/local/bin/php "$worker" reload "$inside" "$outside"
	exit 0
fi
routing stop
[ "$(jexec "$router" sysctl -n net.inet.ip.forwarding)" = 0 ] || fail "Routing failed to stop."
candidate ''
routing start
[ "$(routing status)" = 'IPv4 forwarding enabled.' ] || fail "Forwarding did not start under confirmed filtering."
filter_digest=$digest
pass_before=$(packets 2)
if ! probe "$lan" 192.0.2.2 198.51.100.2; then
	jexec "$router" pfctl -vvsr >&2
	jexec "$router" pfctl -vvs states >&2
	fail "The allowed routed probe failed after PF activation."
fi
pass_after=$(packets 2)
[ "$pass_after" -gt "$pass_before" ] || fail "The pass-rule packet count did not increase."
jexec "$router" pfctl -ss | grep -E 'icmp.*192\.0\.2\.2.*198\.51\.100\.2|icmp.*198\.51\.100\.2.*192\.0\.2\.2' ||
	fail "The reply was delivered without an observable matching ICMP state."
echo "Allowed echo and reply traversed the router with PF state. Pass packets $pass_before -> $pass_after."
probe "$lan" 192.0.2.2 192.0.2.1 >/dev/null
echo "A permitted LAN request to the router received its same-interface reply."
block_before=$(packets 1)
deny "$lan" 192.0.2.3 198.51.100.2
block_after=$(packets 1)
[ "$block_after" -gt "$block_before" ] || fail "The explicit block-rule packet count did not increase."
echo "New LAN flow matched the narrower block before the subnet pass. Block packets $block_before -> $block_after."
default_before=$(packets 0)
deny "$wan" 198.51.100.3 192.0.2.2
default_after=$(packets 0)
[ "$default_after" -gt "$default_before" ] || fail "The default block-rule packet count did not increase."
echo "Unsolicited WAN echo matched the default deny. Default packets $default_before -> $default_after."
deny "$router" 198.51.100.1 198.51.100.2
host_after=$(packets 0)
[ "$host_after" -gt "$default_after" ] || fail "Untagged router-originated traffic did not hit the default deny."
echo "Untagged router-originated traffic remained blocked. Default packets $default_after -> $host_after."
tcp_source 192.0.2.2 771
candidate '<nat><outbound><mode>automatic</mode></outbound></nat>'
routing start
jexec "$router" pfctl -F states
tcp_source 198.51.100.1 772
deny "$lan" 192.0.2.3 198.51.100.2
deny "$wan" 198.51.100.3 192.0.2.2
echo "LAN exception and unsolicited WAN traffic remained blocked with outbound NAT."
jexec "$router" pfctl -sn
jexec "$router" pfctl -vvsr
restored=$(operator rollback "$digest")
[ "$(echo "$restored" | json_field active_sha256)" = "$filter_digest" ] || fail "Could not confirm rollback."
tcp_source 192.0.2.2 773
[ "$(operator status | json_field configured_sha256)" = "$digest" ] || fail "Rollback rewrote the separately saved draft."
routing stop
# Recreate an empty PF kernel inside this disposable router only.
jexec "$router" pfctl -d
jexec "$router" pfctl -F states
jexec "$router" pfctl -R -N -f /dev/null
# PF can retire flushed state objects asynchronously.
tries=0
while [ "$(jexec "$router" pfctl -s info | awk '$1 == "current" && $2 == "entries" {print $3; exit}')" != 0 ]; do
	[ "$tries" -lt 45 ] || fail "The disposable PF state table did not drain."
	sleep 1
	tries=$((tries + 1))
done
routing start
[ "$(operator status | json_field active_sha256)" = "$filter_digest" ] || fail "Did not restore last confirmed rules."
tcp_source 192.0.2.2 774
echo "CLI apply, native readback, rollback and empty-kernel recovery retained the expected traffic behavior."

# An invalid assignment must switch forwarding off even when it was already enabled.
cp "$work/config.xml" "$work/good.xml"
sed "s@<if>$outside</if>@<if>missing987</if>@" "$work/good.xml" > "$work/config.xml"
if routing start; then fail "Forwarding accepted a missing WAN."; fi
[ "$(jexec "$router" sysctl -n net.inet.ip.forwarding)" = 0 ] || fail "Failed start did not close forwarding."
cp "$work/good.xml" "$work/config.xml"
routing start
tcp_source 192.0.2.2 775

# Exercise the same interaction as serial/video option 12 with exclusively local input.
# shellcheck disable=SC2016
console_reply() {
	jexec "$router" /usr/local/bin/php -r '
		require $argv[1] . "/src/usr/local/FreeSense/autoload.php";
		FreeSense\System\LocalAdministrator::requireFreeBsd();
		$service = FreeSense\Firewall\Activation\PolicyActivation::forStore(new FreeSense\Config\ConfigurationStore($argv[2]));
		$view = new FreeSense\Console\FirewallRecovery($service);
		echo $view->open(static function (string $prompt) use ($argv): string {
			echo $prompt, "\n";
			return $argv[3];
		}), "\n";' "$component" "$work" "$1"
}
console_reply CANCEL
[ "$(operator status | json_field active_sha256)" = "$filter_digest" ] || fail "Cancelled console action changed PF."
console_reply ROLLBACK
[ "$(operator status | json_field active_sha256)" = "$digest" ] || fail "Console rollback selected the wrong generation."
tcp_source 198.51.100.1 776
console_reply ROLLBACK
[ "$(operator status | json_field active_sha256)" = "$filter_digest" ] || fail "Console could not restore the filter."
tcp_source 192.0.2.2 777
routing stop
echo "Physical console recovery interaction preserved the draft and the WAN peer verified both rollbacks."
# A private journal read error must return a bounded routing diagnostic and leave the switch off.
mv "$work/firewall-generations.json" "$work/good-journal"
printf '%s\n' 'broken' > "$work/firewall-generations.json"
if problem=$(routing start 2>&1); then fail "Corrupt journal allowed routing."; fi
case "$problem" in "Routing operation failed:"*) ;; *) fail "Native routing error lost its diagnostic." ;; esac
[ "$(jexec "$router" sysctl -n net.inet.ip.forwarding)" = 0 ] || fail "Corrupt journal left forwarding enabled."
mv "$work/good-journal" "$work/firewall-generations.json"
echo "IPv4 routing started only with confirmed policy and working assignments, then stopped cleanly."
