#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced by wan-vnet.sh --wan-lease-return after an actual stock-client renewal.
# shellcheck disable=SC2154,SC2016
[ "$lease_return" = yes ] && [ "$mode" = --wan-observer ] && [ "$store" = /cfg ] || exit 64

json_field() {
	/usr/local/bin/php -r '$value=json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);
		foreach (array_slice($argv, 1) as $field) { $value=$value[$field]; } echo $value;' "$@"
}

public_echo() {
	jexec "$peer" ping -q -c 1 -t 2 -S 203.0.113.7 198.51.100.2
}

firewall list >"$work/result"
revision=$(json_field revision <"$work/result")
/usr/local/bin/php -r '
	$draft=json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);
	$rules=$draft["rules"];
	$rules[]=["enabled"=>true, "interface"=>"wan", "action"=>"pass", "protocol"=>"icmp",
		"source"=>"203.0.113.7", "destination"=>"198.51.100.2"];
	echo json_encode($rules, JSON_THROW_ON_ERROR);' <"$work/result" | firewall save "$revision" >/dev/null
approved=$(firewall check | json_field candidate_sha256)
firewall apply "$approved" >/dev/null
label=$(jexec "$edge" pfctl -q -sr | sed -n 's/.*label "\(fs12_lease_[0-9a-f]*\)".*/\1/p' | sort -u)
printf '%s\n' "$label" | grep -Eq '^fs12_lease_[0-9a-f]{32}$' || fail 'The approved rule has no lease state label.'
public_echo >"$work/result"
grep -F ', 0.0% packet loss' "$work/result"
jexec "$edge" pfctl -q -vv -ss >"$work/result"
grep -Fq "label \"$label\"" "$work/result" || fail 'No native state from the leased WAN rule.'

# Deliberately change only this temporary router's FIB. Its real lease still identifies the first gateway.
jexec "$edge" route -n change -inet default 198.51.100.3 >/dev/null
wait_forward 0
firewall status >"$work/result"
[ "$(json_field lease_return phase <"$work/result")" = withdrawn ] || fail 'Conflicting FIB did not withdraw the WAN rule.'
[ "$(json_field last_confirmed_sha256 <"$work/result")" = "$approved" ] || fail 'Withdrawal replaced the operator approval.'
[ "$(json_field active_sha256 <"$work/result")" != "$approved" ] || fail 'Withdrawal retained the open rules.'
jexec "$edge" pfctl -q -vv -ss >"$work/result"
if grep -Fq "label \"$label\"" "$work/result"; then fail 'Withdrawing the permit left an old labeled state.'; fi
if public_echo; then fail 'The withdrawn WAN rule still reached a local socket.'; fi
jexec "$lan" ping -q -c 1 -t 2 192.0.2.1 >"$work/result"
grep -F ', 0.0% packet loss' "$work/result"

jexec "$edge" route -n change -inet default 198.51.100.1 >/dev/null
wait_forward 1
[ "$(firewall status | json_field active_sha256)" = "$approved" ] || fail 'Restoring the observed tuple did not reopen its approved rules.'
public_echo >"$work/result"
grep -F ', 0.0% packet loss' "$work/result"
routing_service stop
[ "$(firewall status | json_field lease_return phase)" = withdrawn ] || fail 'Stopping the observer left a WAN permit open.'
if public_echo; then fail 'A local socket remained reachable after stopping the observer.'; fi
[ "$(netstat -rn -f inet)" = "$host_routes" ] || fail 'Host routes changed.'
echo 'PASS DHCP return-path approval, selective PF state retirement, local reachability, same-tuple reopening and explicit stop.'
