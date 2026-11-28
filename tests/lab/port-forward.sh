#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Add a routed upstream peer to the existing private firewall-traffic.sh topology.
# shellcheck disable=SC2154
[ "$1" = --port-forward-lab ] || exit 64
client=fspt_${suffix}_upstreamclient
jail -f /dev/null -c name="$client" host.hostname="$client" path=/ persist vnet allow.raw_sockets
created_jails="$client $created_jails"
link=$(ifconfig epair create)
if ! ifconfig "$link" description "$router"; then
	ifconfig "$link" destroy
	fail 'Could not mark the upstream test link.'
fi
created_pairs="$link $created_pairs"
peer=${link%a}b
ifconfig "$link" vnet "$wan"
ifconfig "$peer" vnet "$client"
jexec "$wan" ifconfig "$link" inet 203.0.113.1/24 up
jexec "$client" ifconfig lo0 inet 127.0.0.1/8 up
jexec "$client" ifconfig "$peer" inet 203.0.113.2/24 up
jexec "$client" route add default 203.0.113.1 >/dev/null
jexec "$wan" sysctl net.inet.ip.forwarding=1 >/dev/null
jexec "$router" route add default 198.51.100.2 >/dev/null
jexec "$lan" route add -net 203.0.113.0/24 192.0.2.1 >/dev/null
probe "$client" 203.0.113.2 192.0.2.2 >/dev/null || fail 'Upstream-to-LAN control failed before PF.'
routing stop

source_port=43000
exchange() {
	proto=$1 address=$2 public=$3 target=$4 expected=$5
	source_port=$((source_port + 1))
	before=$(packets 0)
	fixture="$component/tests/lab/forward-peer.php"
	: > "$work/ready"
	jexec "$lan" /usr/local/bin/php "$fixture" serve "$proto" "$address" "$public" "$target" "$source_port" > "$work/ready" &
	peer_pid=$!
	tries=0
	while ! grep -qx ready "$work/ready" && [ "$tries" -lt 50 ]; do tries=$((tries+1)); sleep 0.1; done
	grep -qx ready "$work/ready" || fail 'The intended LAN port did not have a ready listener.'
	request=0 served=0
	jexec "$client" /usr/local/bin/php "$fixture" client "$proto" "$address" "$public" "$target" "$source_port" || request=$?
	wait "$peer_pid" || served=$?
	peer_pid=''
	case "$expected/$request/$served" in
		yes/0/0) ;;
		no/2/2)
			[ "$(packets 0)" -gt "$before" ] || fail 'Missing default-deny packet counter increment.'
			echo "Denied $proto $address:$public with a live LAN listener on 192.0.2.2:$target." ;;
		*) jexec "$router" pfctl -vvsn; jexec "$router" pfctl -vvsr; fail "Unexpected forward result $expected/$request/$served." ;;
	esac
}
forwards() { jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$component/src/usr/local/sbin/freesense-forward" "$@"; }
save_list() {
	revision=$(forwards list | json_field revision)
	forwards replace "$revision" >/dev/null
}
apply_checked() {
	digest=$(operator check | json_field candidate_sha256)
	[ "$(operator apply "$digest" | json_field active_sha256)" = "$digest" ] || fail 'Failed to apply checked port forwards.'
	[ "$(operator status | json_field active_sha256)" = "$digest" ] || fail 'Kernel rule streams differ from the applied generation.'
}
nat_hash() { jexec "$router" pfctl -q -sn | sha256 -q; }
filter_hash() { jexec "$router" pfctl -q -sr | sha256 -q; }
unconfirmed() {
	# shellcheck disable=SC2016
	operator status | /usr/local/bin/php -r '$d = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR); exit(array_key_exists("active_sha256",$d) && $d["active_sha256"] === null ? 0 : 1);' ||
		fail 'A native policy modified independently still appears active.'
	if operator recover; then fail 'Recovery overwrote an unrecognized live generation.'; fi
}

cat > "$work/config.xml" <<CONFIG
<freesense format="2.0"><interfaces>
<lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>
<wan><enable/><if>$outside</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.2</upstream4></wan>
</interfaces></freesense>
CONFIG
alias_cli="$component/src/usr/local/sbin/freesense-alias"
alias_revision=$(jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$alias_cli" list | json_field revision)
printf '%s\n' '["192.0.2.2"]' | jexec "$router" env FREESENSE_CONFIG_DIR="$work" /usr/local/bin/php "$alias_cli" set "$alias_revision" ForwardTestClient >/dev/null
revision=$(operator list | json_field revision)
printf '%s\n' '[{"enabled":true,"action":"pass","source":"@ForwardTestClient","destination":"198.51.100.2","protocol":"tcp"}]' | operator save "$revision" >/dev/null
initial=$(forwards list | json_field revision)
save_list <<'FORWARDS'
[{"id":"11111111111111111111111111111111","enabled":true,"protocol":"tcp/udp","public_port":21440,"public_port_end":21442,"target":"192.0.2.2","target_port":31440},
 {"id":"22222222222222222222222222222222","enabled":true,"protocol":"tcp","public_port":21450,"target":"192.0.2.2","target_port":21450},
 {"id":"33333333333333333333333333333333","enabled":true,"protocol":"udp","public_port":21452,"target":"192.0.2.2","target_port":31452},
 {"id":"44444444444444444444444444444444","enabled":false,"protocol":"udp","public_port":21455,"target":"192.0.2.2","target_port":31455}]
FORWARDS
if printf '[]\n' | forwards replace "$initial"; then fail 'Stale draft write was accepted.'; fi
apply_checked
first=$digest
routing start
native=$(jexec "$router" pfctl -q -sn)
[ "$(printf '%s\n' "$native" | grep -c '^rdr ')" = 4 ] || fail 'Expected four native redirects.'
[ "$(printf '%s\n' "$native" | grep -c '^nat ')" = 0 ] || fail 'Source NAT unexpectedly active.'
jexec "$router" pfctl -q -v -s Tables
jexec "$router" pfctl -q -sn
jexec "$router" pfctl -q -sr
tcp_source 192.0.2.2 771
for proto in tcp udp; do
	for num in 0 1 2; do exchange "$proto" 198.51.100.1 "$((21440 + num))" "$((31440 + num))" yes; done
done
exchange tcp 198.51.100.1 21450 21450 yes
exchange udp 198.51.100.1 21452 31452 yes
exchange udp 198.51.100.1 21450 21450 no
exchange tcp 198.51.100.1 21452 31452 no
exchange udp 198.51.100.1 21455 31455 no
exchange tcp 192.0.2.2 31441 31441 no
exchange udp 198.51.100.1 21443 31443 no
jexec "$router" pfctl -ss
filter=$(filter_hash)
revision=$(operator nat | json_field revision)
operator nat-set "$revision" automatic >/dev/null
apply_checked
automatic=$digest
[ "$automatic" != "$first" ] && [ "$filter" = "$(filter_hash)" ] || fail 'Enabling source NAT changed the filter.'
source_rules=$(operator preview-saved)
nat=$(nat_hash)
jexec "$router" pfctl -q -sn
tcp_source 198.51.100.1 772
exchange tcp 198.51.100.1 21441 31441 yes
exchange udp 198.51.100.1 21442 31442 yes
save_list <<'FORWARDS'
[{"id":"11111111111111111111111111111111","enabled":true,"protocol":"udp","public_port":21440,"public_port_end":21442,"target":"192.0.2.2","target_port":31460},
 {"id":"22222222222222222222222222222222","enabled":false,"protocol":"tcp","public_port":21450,"target":"192.0.2.2","target_port":21450}]
FORWARDS
apply_checked
changed=$digest
[ "$changed" != "$automatic" ] && [ "$nat" != "$(nat_hash)" ] && [ "$filter" != "$(filter_hash)" ] || fail 'Changed mappings lack distinct kernel rules.'
exchange udp 198.51.100.1 21441 31461 yes
exchange tcp 198.51.100.1 21441 31441 no
exchange tcp 198.51.100.1 21450 21450 no
[ "$(operator rollback "$changed" | json_field active_sha256)" = "$automatic" ] || fail 'Rollback selected the wrong generation.'
[ "$(operator status | json_field configured_sha256)" = "$changed" ] || fail 'Rollback changed the ordered draft.'
[ "$nat" = "$(nat_hash)" ] && [ "$filter" = "$(filter_hash)" ] || fail 'Rollback did not reproduce both native streams.'
exchange udp 198.51.100.1 21441 31441 yes
exchange tcp 198.51.100.1 21450 21450 yes

# Independently alter each native stream in the disposable router, verifying the other one stayed intact.
printf '%s\n' "$source_rules" | sed '/^rdr .* proto udp /s/21440:21442/21470:21472/' | jexec "$router" pfctl -q -N -o none -f -
[ "$nat" != "$(nat_hash)" ] && [ "$filter" = "$(filter_hash)" ] || fail 'The native NAT drift control failed.'
unconfirmed
printf '%s\n' "$source_rules" | jexec "$router" pfctl -q -N -o none -f -
[ "$(operator status | json_field active_sha256)" = "$automatic" ] || fail 'Restoring the original translation stream did not match.'
printf '%s\n' "$source_rules" | sed '/^pass out .* proto tcp .*31440:31442 tagged /d' | jexec "$router" pfctl -q -R -o none -f -
[ "$filter" != "$(filter_hash)" ] && [ "$nat" = "$(nat_hash)" ] || fail 'The associated filter drift control failed.'
unconfirmed
printf '%s\n' "$source_rules" | jexec "$router" pfctl -q -R -o none -f -
[ "$(operator status | json_field active_sha256)" = "$automatic" ] || fail 'Restoring the original filter stream did not match.'
routing stop
jexec "$router" pfctl -q -d
jexec "$router" pfctl -q -F all
tries=0
while [ "$(jexec "$router" pfctl -s info | awk '$1 == "current" && $2 == "entries" {print $3; exit}')" != 0 ]; do
	[ "$tries" -lt 45 ] || fail 'The private PF state table did not drain.'
	sleep 1
	tries=$((tries + 1))
done
routing start
[ "$(operator status | json_field active_sha256)" = "$automatic" ] || fail 'Empty-kernel recovery used the edited draft.'
exchange tcp 198.51.100.1 21442 31442 yes
exchange udp 198.51.100.1 21440 31440 yes
exchange tcp 192.0.2.2 31441 31441 no
jexec "$router" ifconfig lo0 inet 192.0.2.2/32 alias
if operator apply "$changed"; then fail 'Apply accepted a target assigned to the firewall itself.'; fi
if routing start; then fail 'Forwarding accepted a target assigned to the firewall itself.'; fi
[ "$(jexec "$router" sysctl -n net.inet.ip.forwarding)" = 0 ] || fail 'Forwarding stayed enabled with a local translation target.'
[ "$(operator status | json_field active_sha256)" = "$automatic" ] || fail 'Live readiness refusal replaced the confirmed rules.'
jexec "$router" ifconfig lo0 inet 192.0.2.2 -alias
routing start
exchange udp 198.51.100.1 21442 31442 yes
echo "PASS port forwarding over a routed WAN, both translation directions, scoped filters, native drift refusal, rollback and confirmed restore: $first $automatic $changed."
