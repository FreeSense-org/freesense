#!/bin/sh
# shellcheck disable=SC1091,SC2016
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Explicit two-jail plain DNS acceptance. Neither jail has a route to the host.
set -eu
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin
export PATH LC_ALL=C
case "${1:-}" in --vnet-lab|--dhcp-registration-lab|--access-lists|--dnssec) ;; *) exit 64;; esac
[ "$(uname -s)" = FreeBSD ] && [ "$(id -u)" = 0 ] &&
	[ "$(sysctl -n security.jail.jailed)" = 0 ] && kldstat -q -m if_epair || exit 64
src=$(CDPATH='' cd "$(dirname "$0")/../../src" && pwd)
work=$(mktemp -d /tmp/freesense-dns.XXXXXXXX)
work=$(realpath "$work")
suffix=${work##*.}
router=fsdnsr_$suffix
peer=fsdnsp_$suffix
jails=''
pair=''
wanpair=''
cleanup() {
	rc=$?
	trap - EXIT HUP INT TERM
	for jailname in $jails; do jail -f /dev/null -r "$jailname" || rc=1; done
	if [ -n "$pair" ] && ifconfig "$pair" > "$work/if" 2>/dev/null; then
		grep -Fq "description: $router" "$work/if" && ifconfig "$pair" destroy || rc=1
	fi
	if [ -n "$wanpair" ] && ifconfig "$wanpair" > "$work/wan-if" 2>/dev/null; then
		grep -Fq "description: $router" "$work/wan-if" && ifconfig "$wanpair" destroy || rc=1
	fi
	[ "$(realpath "$work")" = "$work" ] && find "$work" -depth -delete || rc=1
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
for jailname in "$router" "$peer"; do
	jail -f /dev/null -c name="$jailname" host.hostname="$jailname" path=/ persist vnet
	jails="$jailname $jails"
	jexec "$jailname" ifconfig lo0 inet 127.0.0.1/8 up
done
pair=$(ifconfig epair create)
ifconfig "$pair" description "$router"
remote=${pair%a}b
ifconfig "$pair" vnet "$router"
ifconfig "$remote" vnet "$peer"
jexec "$router" ifconfig "$pair" inet 192.0.2.1/24 up
jexec "$router" ifconfig "$pair" inet 198.51.100.1/24 alias
jexec "$peer" ifconfig "$remote" inet 192.0.2.2/24 up
jexec "$peer" ifconfig "$remote" inet 198.51.100.2/24 alias
mkdir "$work/settings"
command_resolver() {
	jexec "$router" env FREESENSE_CONFIG_DIR="$work/settings" FREESENSE_RESOLVER_DIR="$work/state" \
		/usr/local/bin/php "$src/usr/local/sbin/freesense-resolver" "$@"
}
if [ "$1" = --dnssec ]; then
	. "$src/../tests/lab/resolver-dnssec.sh"
	exit 0
fi
if [ "$1" = --access-lists ]; then
	. "$src/../tests/lab/resolver-access.sh"
	exit 0
fi
if [ "$1" = --dhcp-registration-lab ]; then
	. "$src/../tests/lab/resolver-registration.sh"
	exit 0
fi
config() {
	cat > "$work/settings/config.xml" <<EOF
<freesense format="2.0"><interfaces><lan><enable/><if>$pair</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>
<unbound><enable/><active_interface>$1</active_interface><hosts><host>fixture</host><domain>lab.example</domain><ip>$2</ip></hosts><hosts><domain>dual.example</domain><ip>203.0.113.18,2001:db8::18</ip><aliases><item><host>printer</host><domain>dual.example</domain></item></aliases></hosts></unbound>
</freesense>
EOF
}
config lo0 203.0.113.9
command_resolver check
command_resolver apply
command_resolver status
jexec "$router" drill -4 fixture.lab.example @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.9'
for name in dual.example printer.dual.example; do
	jexec "$router" drill -4 "$name" A @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.18$'
	jexec "$router" drill -4 -t "$name" AAAA @127.0.0.1 | grep 'IN[[:space:]]*AAAA[[:space:]]*2001:db8::18$'
done
for address in 203.0.113.18 2001:db8::18; do
	jexec "$router" drill -4 -x "$address" @127.0.0.1 | grep 'IN[[:space:]]*PTR[[:space:]]*dual.example[.]$'
done
# Verify CHAOS answers before and after applying the saved privacy settings.
for name in hostname.bind version.bind; do
	jexec "$router" drill -4 "$name" CH TXT @127.0.0.1 | grep -q 'rcode: NOERROR'
done
sed -i '' 's|</unbound>|<hideidentity/><hideversion/><prefetch/><dnsrecordcache/></unbound>|' "$work/settings/config.xml"
command_resolver apply
for name in hostname.bind version.bind; do
	jexec "$router" drill -4 "$name" CH TXT @127.0.0.1 | grep 'rcode: REFUSED'
done
for option in prefetch serve-expired; do
	jexec "$router" local-unbound-control -c "$work/state/active.conf" get_option "$option" | grep -x yes
done
echo 'Verified identity and version query refusal and both live cache options.'
sed -i '' 's|</unbound>|<cache_min_ttl>15</cache_min_ttl><cache_max_ttl>180</cache_max_ttl><msgcachesize>10</msgcachesize><incoming_num_tcp>0</incoming_num_tcp><outgoing_num_tcp>20</outgoing_num_tcp><num_queries_per_thread>512</num_queries_per_thread><jostle_timeout>500</jostle_timeout><infra_host_ttl>300</infra_host_ttl><infra_cache_numhosts>5000</infra_cache_numhosts><unwanted_reply_threshold>5000000</unwanted_reply_threshold></unbound>|' "$work/settings/config.xml"
command_resolver apply
live_option() {
	jexec "$router" local-unbound-control -c "$work/state/active.conf" get_option "$1"
}
for pair_value in cache-min-ttl=15 cache-max-ttl=180 msg-cache-size=10485760 rrset-cache-size=20971520 incoming-num-tcp=0 outgoing-num-tcp=20 num-queries-per-thread=512 jostle-timeout=500 infra-host-ttl=300 infra-cache-numhosts=5000 unwanted-reply-threshold=5000000; do
	value=$(live_option "${pair_value%=*}")
	echo "${pair_value%=*} = $value"
	[ "$value" = "${pair_value#*=}" ]
done
jexec "$router" drill -4 fixture.lab.example @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.9'
if jexec "$router" sockstat -4 -l -P tcp | grep -Fq '127.0.0.1:53 '; then exit 1; fi
echo 'Verified live cache and query limits, UDP service and disabled incoming TCP.'
# Occupy only the new LAN TCP listener. The confirmed loopback-only daemon remains recoverable.
# shellcheck disable=SC2016
jexec "$router" /usr/local/bin/php -r '
$socket = stream_socket_server("tcp://192.0.2.1:53");
if (!$socket) exit(1);
touch($argv[1]); while (!file_exists($argv[2])) usleep(20000);
' "$work/occupied" "$work/release" &
holder=$!
for _ in $(jot 80); do [ ! -f "$work/occupied" ] || break; sleep 0.05; done
[ -f "$work/occupied" ]
config lo0,lan 203.0.113.10
if command_resolver apply > "$work/refusal" 2>&1; then exit 1; fi
cat "$work/refusal"
grep -Fq 'Restored the confirmed configuration' "$work/refusal"
jexec "$router" drill -4 fixture.lab.example @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.9'
touch "$work/release"
wait "$holder"
command_resolver apply
command_resolver apply
jexec "$peer" drill -4 -I 192.0.2.2 fixture.lab.example @192.0.2.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.10'
jexec "$peer" drill -t -4 -I 192.0.2.2 -x 203.0.113.10 @192.0.2.1 | grep 'PTR[[:space:]]*fixture.lab.example.'
# Unbound may omit the question on a refused request. Read the DNS response header directly.
refused() {
# shellcheck disable=SC2016
jexec "$peer" /usr/local/bin/php -r '
$context = stream_context_create(["socket" => ["bindto" => $argv[1]]]);
$socket = stream_socket_client($argv[2], $code, $message, 2, STREAM_CLIENT_CONNECT, $context);
stream_set_timeout($socket, 2);
$id = random_int(1, 65535);
$question = "\x07fixture\x03lab\x07example\0" . pack("nn", 1, 1);
fwrite($socket, pack("nnnnnn", $id, 0x0100, 1, 0, 0, 0) . $question);
$reply = fread($socket, 512);
if (strlen($reply) < 12) exit(1);
$header = unpack("nid/nflags", $reply);
if ($header["id"] !== $id || !($header["flags"] & 0x8000) || ($header["flags"] & 15) !== 5) exit(1);
echo "Off-subnet client received DNS REFUSED from ", $argv[2], "\n";' "$1" "$2"
}
refused 198.51.100.2:0 udp://192.0.2.1:53
jexec "$peer" drill -4 -I 192.0.2.2 outside.invalid @192.0.2.1 | grep 'rcode: NXDOMAIN'
# Serve a synthetic upstream zone through the same installed provider in the peer VNET.
mkdir "$work/upstream"
cat > "$work/upstream/config.xml" <<EOF
<freesense format="2.0"><interfaces><lan><enable/><if>$remote</if><ipaddr>192.0.2.2</ipaddr><subnet>24</subnet></lan></interfaces>
<unbound><enable/><active_interface>lo0,lan</active_interface><hosts><host>upstream</host><domain>resolver.testnet</domain><ip>203.0.113.49</ip></hosts><hosts><host>outside</host><domain>unrelated.testnet</domain><ip>203.0.113.55</ip></hosts></unbound></freesense>
EOF
upstream() {
	jexec "$peer" env FREESENSE_CONFIG_DIR="$work/upstream" FREESENSE_RESOLVER_DIR="$work/upstream-state" \
		/usr/local/bin/php "$src/usr/local/sbin/freesense-resolver" "$@"
}
upstream apply
# A second upstream on a non-default port has different data for the nested zone.
cat > "$work/inner.conf" <<'INNER'
server:
  interface: 192.0.2.2@5454
  do-ip6: no
  chroot: ""
  directory: "/"
  username: "unbound"
  use-syslog: no
  pidfile: ""
  access-control: 192.0.2.0/24 allow
  local-zone: "." static
  local-data: "printer.inner.resolver.testnet. A 203.0.113.58"
INNER
jexec "$peer" /usr/sbin/local-unbound -d -c "$work/inner.conf" > "$work/inner.log" 2>&1 &
inner=$!
for _ in $(jot 80); do
	jexec "$peer" sockstat -4l | grep -Fq '192.0.2.2:5454' && break
	kill -0 "$inner" || exit 1
	sleep .05
done
# A suffix override must work even when the rest of the namespace is local-only.
# Use the same locked catalog as the AJAX editor.
jexec "$router" /usr/local/bin/php -r '
	require $argv[1];
	$store = new FreeSense\Config\ConfigurationStore($argv[2]);
	$store->editDocument(static function (DOMDocument $doc): void {
		foreach (["resolver.testnet" => 53, "inner.resolver.testnet" => 5454] as $name => $port) {
			$catalog = FreeSense\Dns\DomainOverrideCatalog::snapshot($doc);
			FreeSense\Dns\DomainOverrideCatalog::change($doc, $catalog["revision"], null,
				["domain" => $name, "port" => $port, "address" => "192.0.2.2", "tls" => false, "description" => "native"]);
		}
	});' "$src/usr/local/FreeSense/autoload.php" "$work/settings"
command_resolver apply
jexec "$router" drill -4 upstream.resolver.testnet @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.49'
jexec "$router" drill -4 -t printer.inner.resolver.testnet @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.58'
jexec "$router" drill -4 outside.unrelated.testnet @127.0.0.1 | grep 'rcode: NXDOMAIN'
config lo0,lan 203.0.113.10
sed -i '' 's#</unbound>#<forwarder>192.0.2.2</forwarder></unbound>#' "$work/settings/config.xml"
command_resolver apply
jexec "$router" drill -4 upstream.resolver.testnet @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.49'
jexec "$router" drill -4 outside.unrelated.testnet @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.55'
sed -i '' 's|</unbound>|<cache_max_ttl>180</cache_max_ttl></unbound>|' "$work/settings/config.xml"
command_resolver apply
jexec "$router" drill -4 outside.unrelated.testnet @127.0.0.1 >/dev/null
jexec "$router" drill -4 outside.unrelated.testnet @127.0.0.1 | awk '$4 == "A" && $5 == "203.0.113.55" && $2 > 0 && $2 <= 180 {print; found=1} END {exit !found}'
echo 'Verified a cached forwarder answer respects the configured maximum TTL.'
sed -i '' 's|<cache_max_ttl>180</cache_max_ttl>|<cache_max_ttl>0</cache_max_ttl>|' "$work/settings/config.xml"
command_resolver apply
[ "$(live_option cache-max-ttl)" = 0 ]
jexec "$router" drill -4 outside.unrelated.testnet @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.55'
echo 'Verified an explicit zero maximum TTL reaches the running resolver.'  
# Private CA and certificate for an isolated DNS-over-TLS provider. No changes to host trust.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=FreeSense-Lab-CA -addext 'basicConstraints=critical,CA:TRUE' -keyout "$work/ca.key" -out "$work/trust.pem" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj /CN=dot.lab.example -keyout "$work/server.key" -out "$work/server.csr" >/dev/null 2>&1
printf '%s\n' 'subjectAltName=DNS:dot.lab.example' 'extendedKeyUsage=serverAuth' >"$work/ext"
openssl x509 -req -in "$work/server.csr" -CA "$work/trust.pem" -CAkey "$work/ca.key" -CAcreateserial -days 1 -extfile "$work/ext" -out "$work/server.pem" >/dev/null 2>&1
sed -e 's/192.0.2.2@5454/192.0.2.2@5853/' -e 's/inner.resolver.testnet/secure.testnet/' "$work/inner.conf" >"$work/tls.conf"
cat >>"$work/tls.conf" <<TLS
  tls-port: 5853
  tls-service-key: "$work/server.key"
  tls-service-pem: "$work/server.pem"
TLS
jexec "$peer" /usr/sbin/local-unbound -d -c "$work/tls.conf" >"$work/tls.log" 2>&1 &
tls_pid=$!
for _ in $(jot 80); do
	jexec "$peer" sockstat -4l | grep -Fq '192.0.2.2:5853' && break
	kill -0 "$tls_pid" || exit 1
	sleep .05
done
secure_config() {
	config lo0,lan 203.0.113.10
	sed -i '' "s|</unbound>|<domainoverrides><domain>secure.testnet</domain><ip>192.0.2.2@5853</ip><forward_tls_upstream/><tls_hostname>$1</tls_hostname></domainoverrides></unbound>|" "$work/settings/config.xml"
}
export SSL_CERT_FILE="$work/trust.pem"
secure_config dot.lab.example
command_resolver apply
jexec "$router" drill -4 printer.secure.testnet @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.58'
secure_config wrong.lab.example
command_resolver apply
jexec "$router" drill -4 printer.secure.testnet @127.0.0.1 | grep 'rcode: SERVFAIL'
sed 's/5853/853/g' "$work/tls.conf" >"$work/default-tls.conf"
jexec "$peer" /usr/sbin/local-unbound -d -c "$work/default-tls.conf" >"$work/default-tls.log" 2>&1 &
default_pid=$!
for _ in $(jot 80); do
	jexec "$peer" sockstat -4l | grep -Fq '192.0.2.2:853' && break
	kill -0 "$default_pid" || exit 1
	sleep .05
done
default_tls() {
	config lo0,lan 203.0.113.10
	sed -i '' "s|</unbound>|<forwarder>192.0.2.2#$1</forwarder><forward_tls_upstream/></unbound>|" "$work/settings/config.xml"
	command_resolver apply
}
default_tls dot.lab.example
jexec "$router" drill -4 printer.secure.testnet @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.58'
default_tls wrong.lab.example
jexec "$router" drill -4 printer.secure.testnet @127.0.0.1 | grep 'rcode: SERVFAIL'
unset SSL_CERT_FILE
default_tls dot.lab.example
jexec "$router" drill -4 printer.secure.testnet @127.0.0.1 | grep 'rcode: SERVFAIL'
echo 'Verified default TLS port, certificate hostname, trust and no plaintext fallback.' 
secure_config dot.lab.example
command_resolver apply
jexec "$router" drill -4 printer.secure.testnet @127.0.0.1 | grep 'rcode: SERVFAIL'
echo 'Verified authenticated TLS answer, refused mismatched hostname and untrusted CA.'

# A separate IPv6-only upstream serves IPv4 loopback clients through the same resolver.
jexec "$router" ifconfig "$pair" inet6 -ifdisabled
jexec "$peer" ifconfig "$remote" inet6 -ifdisabled
jexec "$router" ifconfig "$pair" inet6 2001:db8:85::1 prefixlen 64 alias
jexec "$peer" ifconfig "$remote" inet6 2001:db8:85::2 prefixlen 64 alias
for _ in $(jot 80); do
	if ! jexec "$peer" ifconfig "$remote" | grep '2001:db8:85::2' | grep -q tentative &&
	    ! jexec "$router" ifconfig "$pair" | grep '2001:db8:85::1' | grep -q tentative; then break; fi
	sleep .05
done
sed -e 's/192.0.2.2@5454/2001:db8:85::2/' -e 's/do-ip6: no/do-ip6: yes/' -e 's/192.0.2.0\/24/2001:db8:85::\/64/' -e 's/inner.resolver.testnet/upstream6.testnet/' "$work/inner.conf" >"$work/v6.conf"
jexec "$peer" /usr/sbin/local-unbound -d -c "$work/v6.conf" >"$work/v6.log" 2>&1 &
v6_pid=$!
for _ in $(jot 80); do
	jexec "$peer" sockstat -6l | grep -Fq '2001:db8:85::2' && break
	kill -0 "$v6_pid" || exit 1
	sleep .05
done
for kind in zone default self; do
	config lo0,lan 203.0.113.10
	case "$kind" in
	 zone) xml='<domainoverrides><domain>upstream6.testnet</domain><ip>2001:db8:85::2@53</ip></domainoverrides>';;
	 default) xml='<forwarder>2001:db8:85::2</forwarder>';;
	 self) xml='<forwarder>2001:0db8:85::1</forwarder>';;
	esac
	sed -i '' "s|</unbound>|$xml</unbound>|" "$work/settings/config.xml"
	if [ "$kind" = self ]; then
		if command_resolver apply; then exit 1; fi
	else
		command_resolver apply
	fi
	jexec "$router" drill -4 printer.upstream6.testnet @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.58'
done
echo 'Verified IPv6-only upstream for a zone and default forwarding; self-reference refused with previous service intact.'

# Exercise both sides of the published listener boundary on real IPv6 links.
wanpair=$(ifconfig epair create); wanpeer=${wanpair%a}b
ifconfig "$wanpair" description "$router"
ifconfig "$wanpair" vnet "$router"; ifconfig "$wanpeer" vnet "$peer"
jexec "$router" ifconfig "$wanpair" inet6 -ifdisabled up
jexec "$peer" ifconfig "$wanpeer" inet6 -ifdisabled up
jexec "$router" ifconfig "$wanpair" inet6 2001:db8:86::1 prefixlen 64 alias
jexec "$peer" ifconfig "$wanpeer" inet6 2001:db8:86::2 prefixlen 64 alias
for _ in $(jot 100); do
	if ! jexec "$peer" ifconfig "$wanpeer" | grep '2001:db8:86::2' | grep -q tentative &&
	    ! jexec "$router" ifconfig "$wanpair" | grep '2001:db8:86::1' | grep -q tentative; then break; fi
	sleep .05
done
jexec "$router" ifconfig lo0 inet6 -ifdisabled
if ! jexec "$router" ifconfig lo0 | grep -q 'inet6 ::1 '; then
	jexec "$router" ifconfig lo0 inet6 ::1 prefixlen 128 alias
fi
config lo0,lan 203.0.113.10
sed -i '' "s|</lan></interfaces>|<ipaddrv6>2001:db8:85::1</ipaddrv6><subnetv6>64</subnetv6></lan><wan><enable/><if>$wanpair</if><ipaddrv6>2001:db8:86::1</ipaddrv6><subnetv6>64</subnetv6><upstream6>2001:db8:86::2</upstream6></wan></interfaces><routing6><enable/></routing6>|" "$work/settings/config.xml"
command_resolver apply
jexec "$peer" drill -6 printer.dual.example AAAA @2001:db8:85::1 | grep 'IN[[:space:]]*AAAA[[:space:]]*2001:db8::18'
jexec "$peer" drill -6 -t fixture.lab.example A @2001:db8:85::1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.10'
jexec "$router" drill -6 fixture.lab.example @::1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.10'
jexec "$router" sockstat -6l > "$work/sockets6"
if grep -Eq '(2001:db8:86::1|[*]):53[[:space:]]' "$work/sockets6"; then exit 1; fi
refused '[2001:db8:86::2]:0' 'udp://[2001:db8:85::1]:53'

sed -i '' 's/2001:db8:85::1<\/ipaddrv6>/2001:db8:85::99<\/ipaddrv6>/' "$work/settings/config.xml"
if command_resolver apply; then exit 1; fi
jexec "$peer" drill -6 fixture.lab.example @2001:db8:85::1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.10'
echo 'IPv6 UDP and TCP reached only configured listeners; off-subnet source refused and failed rebinding retained service.'

# Store the same service selection used by the AJAX command, then reconcile separately.
select_service() {
	# shellcheck disable=SC2016
	jexec "$router" /usr/local/bin/php -r '
		require $argv[1];
		$store = new FreeSense\Config\ConfigurationStore($argv[2]);
		$store->editDocument(static function (DOMDocument $doc) use ($argv): array {
			$before = FreeSense\Dns\ResolverSettings::fromDocument($doc)->serviceSettings();
			return FreeSense\Dns\ResolverSettings::replaceService($doc,$before["revision"],$argv[3]==="yes",$argv[4]==="yes");
		});' "$src/usr/local/FreeSense/autoload.php" "$work/settings" "$1" "$2"
}
config lo0,lan 203.0.113.10
select_service no no
command_resolver status | grep -F 'Resolver running.'
command_resolver apply
command_resolver status | grep -F 'Resolver stopped'
select_service yes no
command_resolver apply
jexec "$router" drill -4 fixture.lab.example @127.0.0.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.10'
if jexec "$router" sockstat -4l | grep -Fq '192.0.2.1:53'; then exit 1; fi
select_service yes yes
command_resolver apply
jexec "$peer" drill -4 fixture.lab.example @192.0.2.1 | grep 'IN[[:space:]]*A[[:space:]]*203.0.113.10'
echo 'Saved service settings stopped, restarted on loopback and restored LAN DNS through separate apply.'

upstream stop
# Malformed saved input must not prevent independently stopping the identified running instance.
echo '<invalid' > "$work/settings/config.xml"
if command_resolver apply; then exit 1; fi
command_resolver status | grep -F 'Resolver running.'
command_resolver stop
command_resolver status | grep -F 'Resolver stopped'
echo 'VNET resolver allowed LAN UDP/TCP, denied other clients, served A/PTR, and restored the confirmed daemon after a bind failure.'
