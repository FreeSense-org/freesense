#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced after IPv4 and IPv6 routing controls in the designated three-VNET lab.
# shellcheck disable=SC2154,SC2016
ev=$(realpath "$2")
workers=''; caps=''
capture() {
	jexec "$1" tcpdump -n -p --immediate-mode -U -s 256 -i "$2" -w "$ev/$3.pcap" 'port 31004 or icmp or icmp6' >"$ev/$3.tap" 2>&1 &
	caps="$! $caps"
	for _ in $(jot 40); do grep -q 'listening on' "$ev/$3.tap" && return 0; sleep .1; done; exit 1
}
capture "$lan" "$left" lan; capture "$wan" "$right" wan
serve() {
	jexec "$1" /usr/local/bin/php "$component/tests/lab/floating-peer.php" server "$2" 0 "$3" 0 "$4" "$ev" &
	workers="$! $workers"
	for _ in $(jot 40); do [ ! -f "$ev/$4.ready" ] || return 0; sleep .1; done; exit 1
}
for protocol in udp tcp; do
	serve "$wan" "$protocol" 198.51.100.2 "wan4-$protocol"; serve "$wan" "$protocol" 2001:db8:2::2 "wan6-$protocol"
	serve "$router" "$protocol" 192.0.2.1 "router4-$protocol"; serve "$router" "$protocol" 2001:db8:1::1 "router6-$protocol"
done
sourceport=45000
#!/bin/sh
cat >"$work/config.xml" <<CONFIG
<freesense format="2.0"><interfaces><lan><enable/><if>$inside</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan><wan><enable/><if>$outside</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan></interfaces></freesense>
CONFIG
probe_candidate() {
	action=$1; family=$2; origin=$3; proto=$4; id="$action-$family-$origin-$proto"; sourceport=$((sourceport+1))
	if [ "$family" = inet ]; then src=192.0.2.2; dst=198.51.100.2; local_lan=192.0.2.1; local_wan=198.51.100.1
	else src=2001:db8:1::2; dst=2001:db8:2::2; local_lan=2001:db8:1::1; local_wan=2001:db8:2::1; fi
	from=$lan; case "$origin" in router-in) dst=$local_lan;; router-out) src=$local_wan; from=$router;; esac
	begin=$(/usr/local/bin/php -r 'printf("%.6f",microtime(true));')
	result=0; jexec "$from" /usr/local/bin/php "$component/tests/lab/floating-peer.php" client "$proto" "$src" "$dst" "$sourceport" "$id" "$ev" || result=$?
	end=$(/usr/local/bin/php -r 'printf("%.6f",microtime(true));')
	# A buffered TCP write can outlive a closed application descriptor and retransmit
	# into the next policy. Retire only this private client's timed-out TCP tuple.
	if [ "$proto" = tcp ] && [ "$result" != 0 ]; then jexec "$from" /usr/sbin/tcpdrop "$src" "$sourceport" "$dst" 31004 >"$ev/$id.cleanup" 2>&1 || :; fi
	echo "$id $begin $end" >>"$ev/windows.txt"
	case "$result" in 0) verdict=reply;; 3) verdict='timeout';; 4) verdict=local-refusal;; 5) verdict=reset;; 6) verdict=socket-error;; *) fail "Probe failure $id/$result";; esac
	echo "$action $family $origin $proto $src $sourceport $dst $id $verdict" >>"$ev/observations.txt"
	expected='timeout'
	case "$origin:$action" in
		forwarded:baseline|forwarded:out-pass-first|forwarded:in-soft-block|forwarded:in-quick-pass|forwarded:both|forwarded:switch-*) expected=reply;;
		router-in:baseline|router-in:in-quick-pass|router-in:both) expected=reply;;
		router-out:out-only|router-out:both|router-out:recovered) expected=reply;;
		router-out:*) expected=local-refusal;;
		forwarded:reject) [ "$verdict" != reply ] || fail "Rejected flow $id reached the listener."; return 0;;
	esac
	[ "$verdict" = "$expected" ] || fail "$id expected $expected, observed $verdict."
}
for matrix in baseline out-soft-block out-quick-block out-pass-first in-soft-block in-quick-block in-soft-pass in-quick-pass both match-only match-quick out-only reject; do
	rev=$(operator list | json_field revision)
	/usr/local/bin/php "$component/tests/lab/floating-policy-rows.php" "$matrix" >"$ev/$matrix.rows"
	operator save "$rev" <"$ev/$matrix.rows" >"$ev/$matrix.saved"
	operator preview-saved >"$ev/$matrix.pf"
	new=$(operator check | json_field candidate_sha256)
	[ "$(operator apply "$new" | json_field active_sha256)" = "$new" ] || fail "Failed to activate $matrix."
	[ "$(operator status | json_field active_sha256)" = "$new" ] || fail "Policy $matrix did not receive native confirmation."
	jexec "$router" pfctl -vvs info >"$ev/$matrix.info"
	jexec "$router" pfctl -sr >"$ev/$matrix.native"
	echo "$matrix $new" >>"$ev/generations.txt"
	for fam in inet inet6; do
		for transport in tcp udp; do probe_candidate "$matrix" "$fam" forwarded "$transport"; done
		case "$matrix" in baseline|out-only|in-quick-pass|in-quick-block|both|match-only)
			probe_candidate "$matrix" "$fam" router-in udp; probe_candidate "$matrix" "$fam" router-out udp;;
		esac
	done
	jexec "$router" pfctl -vvsr >"$ev/$matrix.counters"
	jexec "$router" pfctl -vv -s states >"$ev/$matrix.states"
done
previous=$(awk '$1=="out-only"{print $2}' "$ev/generations.txt")
[ "$(operator rollback "$new" | json_field active_sha256)" = "$previous" ]
jexec "$router" pfctl -qd; jexec "$router" pfctl -q -F all
for _ in $(jot 60); do jexec "$router" pfctl -si 2>/dev/null | grep -Eq 'current entries[[:space:]]+0([[:space:]]|$)' && break; sleep .2; done
[ "$(operator recover | json_field active_sha256)" = "$previous" ]
jexec "$router" pfctl -sr >"$ev/recovered.native"; cmp "$ev/recovered.native" "$ev/out-only.native"
for fam in inet inet6; do probe_candidate recovered "$fam" router-out udp; probe_candidate recovered "$fam" forwarded udp; done
# A live PF state is keyed by its tuple. Review of a floating rule affects new flows.
for mode in historical out-quick-block; do
	rev=$(operator list | json_field revision)
	/usr/local/bin/php "$component/tests/lab/floating-policy-rows.php" "$mode" | operator save "$rev" >"$ev/switch-$mode.saved"
	digest=$(operator check | json_field candidate_sha256); operator apply "$digest" >"$ev/switch-$mode.active"
	sourceport=45500
	for fam in inet inet6; do probe_candidate "switch-$mode" "$fam" forwarded udp; done
done
for fam in inet inet6; do probe_candidate switched-fresh "$fam" forwarded udp; done

touch "$ev/stop"; for pid in $workers; do wait "$pid"; done
for pid in $caps; do kill -INT "$pid"; done; for pid in $caps; do wait "$pid"; done
echo 'Passed 86 IPv4/IPv6 floating policy exchanges, state transitions and verified generation recovery.'
