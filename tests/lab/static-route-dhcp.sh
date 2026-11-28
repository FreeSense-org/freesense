#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced after an actual stock dhclient handshake in the isolated WAN fixture.
# shellcheck disable=SC2154,SC2016
[ "$1" = --static-routes-dhcp ] || exit 64
inside=$(ifconfig epair create)
if ! ifconfig "$inside" description "$edge"; then ifconfig "$inside" destroy; inside=''; exit 1; fi
ifconfig "$inside" vnet "$edge"
ifconfig "${inside%a}b" vnet "$peer"
jexec "$edge" ifconfig "$inside" inet 192.0.2.1/24 up
jexec "$peer" ifconfig "${inside%a}b" inet 192.0.2.2/24 up
jexec "$peer" ifconfig lo0 inet 203.0.113.66/32 alias
jexec "$edge" env "ROUTE_LAB_NIC=$inside" /usr/local/bin/php -r '
require "/fixture/src/usr/local/FreeSense/autoload.php";
(new FreeSense\Config\ConfigurationStore("/cfg"))->editDocument(function (DOMDocument $doc): void {
	$section = $doc->getElementsByTagName("interfaces")->item(0);
	$lan = $section->getElementsByTagName("lan")->item(0) ?? $section->appendChild($doc->createElement("lan"));
	$lan->replaceChildren();
	foreach (["enable"=>"","if"=>getenv("ROUTE_LAB_NIC"),"ipaddr"=>"192.0.2.1","subnet"=>"24"] as $name=>$value) $lan->appendChild($doc->createElement($name,$value));
});'
routes() { jexec "$edge" env FREESENSE_CONFIG_DIR=/cfg /usr/local/bin/php /fixture/src/usr/local/sbin/freesense-static-routes "$@"; }
pick() { /usr/local/bin/php -r 'echo json_decode(stream_get_contents(STDIN),true,flags:JSON_THROW_ON_ERROR)[$argv[1]];' "$1"; }
revision() { routes list | pick revision; }
gw=$(printf '%s\n' '{"enabled":true,"name":"SiteLink","role":"lan","address":"192.0.2.2"}' | routes save-gateway "$(revision)" | pick id)
id=$(printf '{"enabled":true,"destination":"198.51.100.3/32","gateway":"%s"}\n' "$gw" | routes save-route "$(revision)" | pick id)
if routes apply "$(revision)" all; then fail 'A host route diverted a host on the active DHCP-connected subnet.'; fi
printf '{"enabled":true,"destination":"203.0.113.64/27","gateway":"%s"}\n' "$gw" | routes save-route "$(revision)" "$id" >/dev/null
routes apply "$(revision)" all >/dev/null
jexec "$edge" route -n get -inet 203.0.113.66 | grep -F "interface: $inside"
jexec "$edge" ping -q -c 1 -t 2 -S 192.0.2.1 203.0.113.66 | grep '0.0% packet loss'
routes remove-route "$(revision)" "$id" >/dev/null
routes apply "$(revision)" routes >/dev/null
check_ready
jexec "$edge" route -n get -inet default | grep -F 'gateway: 198.51.100.1'
echo 'Static routing preserved the actual DHCP lease/default and refused an overlapping host route.'
