#!/bin/sh
# shellcheck disable=SC2015,SC2016,SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Source only from wan-vnet.sh in its private four-VNET lab with the signed dpinger.
[ "$store" = /cfg ] && [ -d "$EV" ] || exit 64
lan=fswan_${suffix}_lan
alternate=fswan_${suffix}_alt
new_pair() { new=$(ifconfig epair create); ifconfig "$new" description "$edge"; extra_pairs="$new $extra_pairs"; }
new_pair; lan_if=$new; lan_peer=${new%a}b
ifconfig "$lan_if" vnet "$edge"; ifconfig "$lan_peer" vnet "$lan"
new_pair; opt=$new; opt_peer=${new%a}b
ifconfig "$opt" vnet "$edge"; ifconfig "$opt_peer" vnet "$alternate"
jexec "$edge" ifconfig "$lan_if" inet 192.0.2.1/24 up
jexec "$lan" ifconfig "$lan_peer" inet 192.0.2.11/24 up
jexec "$edge" ifconfig "$pair" inet 198.51.100.2/24 up
jexec "$edge" ifconfig "$opt" inet 198.18.0.2/24 up
jexec "$alternate" ifconfig "$opt_peer" inet 198.18.0.1/24 up
jexec "$alternate" ifconfig lo0 inet 203.0.113.7/32 alias
v6() { jexec "$1" ifconfig "$2" inet6 -ifdisabled auto_linklocal; jexec "$1" ifconfig "$2" inet6 "$3" alias; }
v6 "$edge" "$lan_if" 2001:db8:1::1/64; v6 "$lan" "$lan_peer" 2001:db8:1::11/64
v6 "$edge" "$pair" 2001:db8:2::2/64; v6 "$peer" "$other" 2001:db8:2::1/64
v6 "$edge" "$opt" 2001:db8:3::2/64; v6 "$alternate" "$opt_peer" 2001:db8:3::1/64
jexec "$peer" ifconfig "$other" inet6 fe80::5/64 alias
jexec "$alternate" ifconfig "$opt_peer" inet6 fe80::7/64 alias
for uplink in "$peer" "$alternate"; do jexec "$uplink" ifconfig lo0 inet6 2001:db8:99::7/128 alias; done
for n in "$edge" "$peer" "$alternate" "$lan"; do
	for _ in $(jot 30); do jexec "$n" ifconfig -a | grep -q tentative || break; sleep .2; done
done
r() { jexec "$1" route -n add "$2" "$3" "$4" >/dev/null; }
r "$lan" -inet default 192.0.2.1
r "$lan" -inet6 default 2001:db8:1::1
r "$edge" -inet default 198.51.100.1
r "$edge" -inet6 default "fe80::5%$pair"
r "$edge" -inet6 2001:db8:99::7/128 2001:db8:3::1
r "$peer" -inet 192.0.2.0/24 198.51.100.2
r "$alternate" -inet 192.0.2.0/24 198.18.0.2
r "$peer" -inet6 2001:db8:1::/64 2001:db8:2::2
r "$alternate" -inet6 2001:db8:1::/64 2001:db8:3::2
cat >"$jroot/cfg/config.xml" <<XML
<freesense format="2.0"><interfaces>
<lan><enable/><if>$lan_if</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>
<wan><enable/><if>$pair</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4><ipaddrv6>2001:db8:2::2</ipaddrv6><subnetv6>64</subnetv6><upstream6>fe80::5</upstream6></wan>
<opt1><enable/><if>$opt</if><ipaddr>198.18.0.2</ipaddr><subnet>24</subnet></opt1></interfaces>
<routing6><enable/></routing6><nat><outbound><mode>disabled</mode></outbound></nat><firewall>
<rule id="11111111111111111111111111111111" enabled="true" action="pass" traffic="floating" interfaces="wan,opt1" direction="out" quick="true" protocol="icmp" source="any" destination="any" icmp_types="8"/>
<rule id="22222222222222222222222222222222" enabled="true" action="pass" traffic="floating" interfaces="wan,opt1,lan" direction="out" quick="true" family="inet6" protocol="icmp" source="any" destination="any"/>
<rule id="33333333333333333333333333333333" enabled="true" action="pass" traffic="floating" interfaces="opt1" direction="in" quick="true" family="inet6" protocol="icmp" source="any" destination="any" icmp_types="135,136"/>
</firewall></freesense>
XML
cli() { c=$1; shift; jexec "$edge" env FREESENSE_CONFIG_DIR=/cfg "/usr/local/sbin/freesense-$c" "$@"; }
field() { /usr/local/bin/php -r 'echo json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR)[$argv[1]];' "$1"; }
fw() { cli firewall "$@"; }; apply_checked() { fw apply "$(fw check | field candidate_sha256)"; }
revision() { cli static-routes list | field revision; }
gateway() { printf '%s\n' "{\"name\":\"$1\",\"role\":\"opt1\",\"address\":\"$2\",\"enabled\":true}" | cli static-routes save-gateway "$(revision)" | field id; }
alt4=$(gateway Alt4 198.18.0.1)
cli static-routes apply "$(revision)" gateways >/dev/null
setup() { jexec "$edge" /usr/local/bin/php /fixture/tests/lab/gateway-rule-setup.php "$1"; }
setup groups; apply_checked >/dev/null
cli routing start; cli ipv6 start; cli gateway-monitor start
monitor_state() { cli gateway-monitor status | /usr/local/bin/php -r 'foreach(json_decode(stream_get_contents(STDIN),true)["gateways"] as $r) if($r["id"]===$argv[1]) echo $r["state"];' "$1"; }
expect_state() { for _ in $(jot 45); do [ "$(monitor_state "$1")" = "$2" ] && return; sleep 1; done; fail "Gateway $1 did not become $2"; }
for g in wan4 wan6 "$alt4"; do expect_state "$g" online; done
setup rules
fw preview-saved >"$EV/proposed.pf"
if ! apply_checked >"$EV/first-approval.json"; then
	jexec "$edge" pfctl -sr >"$EV/refused-live.pf"
	jexec "$edge" pfctl -vnf - <"$EV/proposed.pf" >"$EV/refused-parser.pf" 2>&1
	fw status
	jexec "$edge" env FREESENSE_CONFIG_DIR=/cfg /usr/local/bin/php -r 'require "/usr/local/FreeSense/autoload.php"; $s = new FreeSense\Config\ConfigurationStore("/cfg"); $a = FreeSense\Firewall\Activation\PolicyActivation::forStore($s); try { $a->apply($argv[1]); } catch (Throwable $e) { echo get_class($e), " ", $e->getMessage(), " ", $e->getFile(), ":", $e->getLine(), "\n"; }' "$(fw check | field candidate_sha256)"
	fail 'The real System PF owner refused the first group candidate.'
fi
jexec "$edge" pfctl -sr >"$EV/first.pf"
setup guard
defaults() { for f in inet inet6; do jexec "$edge" route -n get "-$f" default | awk '/gateway:|interface:/'; done; }
defaults >"$EV/defaults.before"
fixture=/fixture/tests/lab/gateway-rule-packets.php
jexec "$peer" /usr/local/bin/php "$fixture" serve A >"$EV/server-a" 2>&1 &
jexec "$alternate" /usr/local/bin/php "$fixture" serve B >"$EV/server-b" 2>&1 &
for _ in $(jot 15); do grep -q ready "$EV/server-a" && grep -q ready "$EV/server-b" && break; sleep .2; done
grep -q ready "$EV/server-a" && grep -q ready "$EV/server-b" || fail 'Private response servers did not start.'
probe() { jexec "$lan" /usr/local/bin/php "$fixture" probe "$@"; }
expect_path() { value=$(probe "$1" "$2" "$3"); printf '%s IPv%s %s -> %s (expected %s)\n' "$1" "$2" "$3" "$value" "$4"; [ "$value" = "$4" ] || fail 'Wrong route decision.'; }
jexec "$peer" tcpdump -ni "$other" -U -s 128 -w - 'udp portrange 5101-5106 or tcp portrange 5101-5106' >"$EV/a.pcap" 2>"$EV/a-capture.log" & capture_a=$!
jexec "$alternate" tcpdump -ni "$opt_peer" -U -s 128 -w - 'udp portrange 5101-5106 or tcp portrange 5101-5106' >"$EV/b.pcap" 2>"$EV/b-capture.log" & capture_b=$!
expect_path udp 4 5101 B; expect_path tcp 4 5102 B
expect_path udp 4 5104 A; expect_path udp 6 5101 A; expect_path tcp 6 5104 B
expect_path tcp 4 5105 B; expect_path udp 4 5106 B; expect_path tcp 6 5105 A
equal=''; for _ in $(jot 12); do equal="$equal$(probe udp 4 5103)"; done
echo "Equal-tier peers over 12 fresh UDP states: $equal"
case "$equal" in *A*B*|*B*A*) ;; *) fail 'Equal tier did not exercise both uplinks.';; esac
jexec "$lan" /usr/local/bin/php "$fixture" hold tcp 4 5101 >"$EV/hold-tcp" & hold_tcp=$!
jexec "$lan" /usr/local/bin/php "$fixture" hold udp 4 5101 >"$EV/hold-udp" & hold_udp=$!
for _ in $(jot 15); do grep -q '^B$' "$EV/hold-tcp" && grep -q '^B$' "$EV/hold-udp" && break; sleep .2; done
grep -q '^B$' "$EV/hold-tcp" && grep -q '^B$' "$EV/hold-udp" || fail 'Expected established flows on B.'
printf 'block in quick inet proto icmp icmp-type echoreq\npass all\n' | jexec "$alternate" pfctl -f -
jexec "$alternate" pfctl -e
expect_state "$alt4" down
for _ in $(jot 12); do [ "$(probe udp 4 5101)" = A ] && break; sleep 1; done
expect_path udp 4 5101 A; expect_path tcp 4 5102 A; expect_path udp 6 5101 A
expect_path tcp 4 5105 A; expect_path udp 4 5106 A
jexec "$lan" touch /tmp/gateway-rule-resume
wait "$hold_tcp"; wait "$hold_udp"
[ "$(tr -d '\n' <"$EV/hold-tcp")" = BB ] && [ "$(tr -d '\n' <"$EV/hold-udp")" = BB ] || fail 'An already established state switched uplinks.'
echo 'Established TCP and UDP flows retained their original B path across automatic failover.'
# Measured loss retains a pass to the FIB. Missing address/flags honor the original skip switch.
jexec "$edge" ifconfig "$opt" inet 198.18.0.2 delete
fw reconcile-gateways >/dev/null
expect_path tcp 4 5105 none; expect_path udp 4 5106 A; expect_path tcp 6 5105 A
jexec "$edge" ifconfig "$opt" inet 198.18.0.2/24 alias
fw reconcile-gateways >/dev/null
expect_path tcp 4 5105 A
cli gateway-monitor stop
expect_path udp 4 5101 A; expect_path tcp 4 5102 none; expect_path udp 4 5104 A
fw status >"$EV/down.json"
active=$(field active_sha256 <"$EV/down.json")
# Clear only this verification VNET's rules to simulate an empty kernel after a cold boot.
jexec "$edge" pfctl -d; jexec "$edge" pfctl -F all >/dev/null 2>&1
for _ in $(jot 60); do
	jexec "$edge" pfctl -si 2>/dev/null | grep -Eq 'current entries[[:space:]]+0([[:space:]]|$)' && break
	sleep .2
done
jexec "$edge" pfctl -si 2>/dev/null | grep -Eq 'current entries[[:space:]]+0([[:space:]]|$)' || fail 'Fixture PF state cleanup did not complete.'
setup earlier-boot
fw recover >/dev/null
expect_path tcp 4 5105 none; expect_path udp 4 5106 A
cli static-routes start >/dev/null
fw reconcile-gateways >/dev/null
expect_path udp 4 5101 A; expect_path tcp 4 5102 none; expect_path udp 6 5104 B
expect_path udp 4 5105 A; expect_path tcp 4 5106 A
fw rollback "$active" >/dev/null
expect_path udp 4 5101 none
expect_path udp 4 5104 none; expect_path tcp 4 5105 none; expect_path udp 6 5105 none
# The existing active policy now has no gateway rules. Gateway and group approvals remain separate.
jexec "$lan" ifconfig "$lan_peer" inet6 fe80::9/64 alias
for upstream in "$lan" "$peer"; do jexec "$upstream" ifconfig lo0 inet6 2001:db8:98::7/128 alias; done
r "$alternate" -inet6 2001:db8:98::7/128 2001:db8:3::2
r "$peer" -inet6 2001:db8:3::/64 2001:db8:2::2
for _ in $(jot 20); do jexec "$lan" ifconfig "$lan_peer" | grep -q tentative || break; sleep .2; done
jexec "$peer" /usr/local/bin/php "$fixture" serve6 A >"$EV/server-six-a" 2>&1 &
jexec "$lan" /usr/local/bin/php "$fixture" serve6 B >"$EV/server-six-b" 2>&1 &
for _ in $(jot 20); do grep -q ready "$EV/server-six-a" && grep -q ready "$EV/server-six-b" && break; sleep .2; done
grep -q ready "$EV/server-six-a" && grep -q ready "$EV/server-six-b" || fail 'Scoped IPv6 gateway responders did not start.'
setup weighted-groups
jexec "$alternate" pfctl -d
cli gateway-monitor start
alt6=$(cli static-routes list | /usr/local/bin/php -r 'foreach(json_decode(stream_get_contents(STDIN),true)["gateways"] as $g) if($g["name"]==="Alt6") echo $g["id"];')
for g in wan4 wan6 "$alt4" "$alt6"; do expect_state "$g" online; done
apply_checked >"$EV/weighted-approval.json"
setup weight-guard
wprobe() { if [ "$1" = 6 ]; then jexec "$alternate" /usr/local/bin/php "$fixture" probe6 udp 6 5103; else probe udp 4 5103; fi; }
weights() {
	for family in 4 6; do
	batch=''; for _ in $(jot 16); do batch="$batch$(wprobe "$family")"; done
	count_a=$(printf %s "$batch" | tr -cd A | wc -c | tr -d ' ')
	count_b=$(printf %s "$batch" | tr -cd B | wc -c | tr -d ' ')
	echo "Weighted IPv$family fresh 1:3 pool: $batch ($count_a A, $count_b B)"
	[ "$count_a" = 4 ] && [ "$count_b" = 12 ] || fail 'Weighted route pool did not deliver the reviewed ratio.'
	done
}
weights
toggle_sticky() { cli static-routes set-sticky "$(cli static-routes load-balancing | field revision)" "$@" >/dev/null; }
toggle_sticky on
fw reconcile-gateways >/dev/null
weights
apply_checked >"$EV/sticky-approval.json"
jexec "$edge" pfctl -sr >"$EV/sticky.pf"
grep -q 'round-robin sticky-address' "$EV/sticky.pf" || fail 'Native filter lost the reviewed sticky pool.'
six=$(wprobe 6)
case "$six" in A|B) ;; *) fail 'Scoped sticky IPv6 source could not reach the eligible tier.';; esac
for _ in $(jot 3); do [ "$(wprobe 6)" = "$six" ] || fail 'IPv6 source lost sticky gateway affinity.'; done
echo "Four IPv6 UDP states from one source used scoped sticky gateway $six."
by_source=''; chosen_b=''
for n in $(jot 8 11); do
	src=192.0.2.$n
	[ "$n" = 11 ] || jexec "$lan" ifconfig "$lan_peer" inet "$src/32" alias
	first=$(probe udp 4 5103 "$src")
	case "$first" in A|B) ;; *) fail 'Sticky source did not reach an approved uplink.';; esac
	for _ in $(jot 3); do [ "$(probe udp 4 5103 "$src")" = "$first" ] || fail 'A fresh connection from one sticky source changed path.'; done
	by_source="$by_source$first"
	[ "$first" != B ] || chosen_b=$src
done
echo "Eight sticky source addresses using four fresh UDP sockets each: $by_source"
case "$by_source" in *A*B*|*B*A*) ;; *) fail 'Sticky sources did not exercise both eligible uplinks.';; esac
jexec "$edge" pfctl -s Sources >"$EV/sticky.sources"
jexec "$edge" pfctl -st | grep 'src.track' >"$EV/sticky.timeout"
grep -Eq '^src.track[[:space:]]+0s?$' "$EV/sticky.timeout" || fail 'Unexpected native source tracking timeout.'
jexec "$edge" pfctl -k 192.0.2.18 >/dev/null
for _ in $(jot 35); do
	jexec "$edge" pfctl -s Sources | grep -q '^192\.0\.2\.18 ->' || break
	sleep 1
done
jexec "$edge" pfctl -s Sources | grep -q '^192\.0\.2\.18 ->' && fail 'Sticky association did not retire after its last state.'
case "$(probe udp 4 5103 192.0.2.18)" in A|B) ;; *) fail 'Expired sticky source could not acquire a new path.';; esac
echo 'A single source lost its sticky association after all four test states ended and then acquired a new path.'
# Only this jail's global source timeout belongs to the policy being tested.
native_option() { jexec "$edge" pfctl -s timeouts | awk -v key="$1" '$1 == key {print $2}'; }
set_fixture_option() { printf 'set timeout %s %s\n' "$1" "$2" | jexec "$edge" pfctl -m -O -f -; }
set_fixture_option udp.first 47
toggle_sticky on 20
[ "$(native_option src.track)" = 0s ] || fail 'Saving a timer draft changed native PF.'
apply_checked >"$EV/timed-approval.json"
[ "$(native_option src.track)" = 20s ] && [ "$(native_option udp.first)" = 47s ] || fail 'Selective timeout apply failed.'
jexec "$lan" ifconfig "$lan_peer" inet 192.0.2.19/32 alias
srcnode() { jexec "$edge" pfctl -s Sources | grep '^192\.0\.2\.19 ->'; }
h=$(probe udp 4 5103 192.0.2.19)
case "$h" in A|B) ;; *) fail 'New timed sticky source did not reach a gateway.';; esac
for _ in $(jot 3); do [ "$(probe udp 4 5103 192.0.2.19)" = "$h" ] || fail 'Source lost affinity with open states.'; done
srcnode >"$EV/timed-states"
grep -Eq 'states 4,' "$EV/timed-states" || fail 'Four independent sticky sessions were not recorded.'
jexec "$edge" pfctl -k 192.0.2.19 >/dev/null
for _ in $(jot 80); do
	srcnode | grep -q 'states 0,' && break
	sleep .25
done
srcnode | grep -q 'states 0,' || fail 'The private sticky source did not reach zero states with its retained association.'
start_time=$(date +%s)
sleep 5
srcnode >"$EV/timed-idle" || fail 'The idle association expired before its 20-second timeout.'
grep -Eq 'states 0,' "$EV/timed-idle" || fail 'The source node still had a state holding it open.'
for _ in $(jot 60); do srcnode >/dev/null || break; sleep 1; done
elapsed=$(($(date +%s)-start_time))
if srcnode >/dev/null || [ "$elapsed" -lt 19 ]; then fail 'The idle source timeout did not expire within the native collection window.'; fi
echo "Four sticky UDP sessions used $h. Their zero-state source node remained after five seconds and disappeared after $elapsed seconds (configured 20)."
toggle_sticky on 0
apply_checked >"$EV/timer-reset.json"
[ "$(native_option src.track)" = 0s ] && [ "$(native_option udp.first)" = 47s ] || fail 'Clearing the timeout changed another PF option.'
fw rollback "$(field active_sha256 <"$EV/timer-reset.json")" >/dev/null
[ "$(native_option src.track)" = 20s ] && [ "$(native_option udp.first)" = 47s ] || fail 'Rollback did not restore the approved timeout.'
set_fixture_option src.track 31
if fw recover >"$EV/foreign-timer-refusal" 2>&1; then fail 'A foreign source tracking timeout was adopted.'; fi
[ "$(native_option src.track)" = 31s ] || fail 'Recovery overwrote a foreign timer.'
set_fixture_option src.track 20
fw recover >/dev/null
toggle_sticky on 20
pf_down='block in quick inet proto icmp icmp-type echoreq'
printf '%s\npass all\n' "$pf_down" | jexec "$alternate" pfctl -f -
jexec "$alternate" pfctl -e
expect_state "$alt4" down
for _ in $(jot 12); do [ "$(probe udp 4 5103 "$chosen_b")" = A ] && break; sleep 1; done
[ "$(probe udp 4 5103 "$chosen_b")" = A ] || fail 'A stale sticky source kept a removed next hop for a new state.'
echo 'A formerly sticky B client reached A with fresh UDP while B was ineligible.'
jexec "$alternate" pfctl -d
jexec "$edge" ping -n -S 198.18.0.2 -c 2 198.18.0.1 >"$EV/recovery-echo" || fail 'Direct echo did not resume on the restored alternate.'
# dpinger retains its complete 60-second loss window, including samples before the link recovered.
for _ in $(jot 80); do
	value=$(monitor_state "$alt4"); echo "$value" >>"$EV/recovery-samples"
	[ "$value" = online ] && break
	sleep 1
done
[ "$value" = online ] || fail 'Restored echo path did not return to online after a full native measurement window.'
fw reconcile-gateways >/dev/null
toggle_sticky off
fw reconcile-gateways >/dev/null
jexec "$edge" pfctl -sr | grep -q 'round-robin sticky-address' || fail 'A saved draft cleared sticky before firewall approval.'
apply_checked >"$EV/plain-approval.json"
weights
fw rollback "$(field active_sha256 <"$EV/plain-approval.json")" >/dev/null
jexec "$edge" pfctl -sr | grep -q 'round-robin sticky-address' || fail 'Rollback did not restore sticky pool selection.'
cli gateway-monitor stop
# Simulate fresh PF in the fixture stack, keeping the unrelated sentinel as an additional check.
jexec "$edge" pfctl -d; jexec "$edge" pfctl -F all >/dev/null 2>&1
set_fixture_option src.track 0
set_fixture_option udp.first 47
for _ in $(jot 60); do
	jexec "$edge" pfctl -si 2>/dev/null | grep -Eq 'current entries[[:space:]]+0([[:space:]]|$)' && break
	sleep .2
done
fw recover >"$EV/timer-cold.json"
[ "$(native_option src.track)" = 20s ] && [ "$(native_option udp.first)" = 47s ] || fail 'Cold replay did not selectively restore the approved source timeout.'
setup timeout-hostnames
[ "$(native_option udp.first)" = 47s ] || fail 'DNS-only refresh changed an independent timeout.'
echo 'Reset, rollback, foreign timeout refusal and cold replay preserved the unrelated 47-second UDP timeout.'
# Verify the complete user-input range on a separate disposable stack with no active sticky rules.
printf 'set timeout src.track 2147483647\n' | jexec "$alternate" pfctl -m -O -f -
jexec "$alternate" pfctl -st | grep -Eq '^src\.track[[:space:]]+2147483647s$' || fail 'FreeBSD did not read back the maximum signed timeout.'
printf 'set timeout src.track 0\n' | jexec "$alternate" pfctl -m -O -f -
# An unreferenced anchor in the private upstream jail verifies the documented maximum against actual PF.
{
	printf 'pass in quick on %s route-to { ' "$opt_peer"
	/usr/local/bin/php -r 'for($i=0;$i<384;++$i) echo "(", $argv[1], " ", ($i%2 ? "198.18.0.1" : "198.18.0.2"), ") ";' "$opt_peer"
	printf '} round-robin sticky-address inet proto udp from any to 203.0.113.7 port 5166 keep state\n'
} >"$EV/pool-limit.pf"
jexec "$alternate" pfctl -a fs_test_pool_limit -nf - <"$EV/pool-limit.pf"
jexec "$alternate" pfctl -a fs_test_pool_limit -f - <"$EV/pool-limit.pf"
jexec "$alternate" pfctl -a fs_test_pool_limit -sr >"$EV/pool-limit.live"
/usr/local/bin/php -r '$s=file_get_contents($argv[1]); exit(substr_count($s,"198.18.0.")===384 ? 0 : 1);' "$EV/pool-limit.live" || fail 'Kernel did not retain all 384 reviewed pool entries.'
echo 'Weighted fresh-state distribution, sticky source consistency, failover, draft isolation and sticky rollback passed.'
defaults >"$EV/defaults.after"; cmp "$EV/defaults.before" "$EV/defaults.after"
kill -INT "$capture_a" "$capture_b"; wait "$capture_a" || :; wait "$capture_b" || :
echo 'Fresh policy routes and actual equal-tier selection, distinct all-down actions, keep-state, rollback, empty-kernel recovery and the independent defaults passed.'
