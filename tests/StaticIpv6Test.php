<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\Automatic\NeighborDiscovery;
use FreeSense\Network\Interfaces\StaticIpv6;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr></wan></interfaces></freesense>';
$doc = ConfigurationDocument::parse($xml);
$require = static function (bool $ok): void { if (!$ok) { throw new RuntimeException('Unexpected IPv6 policy result.'); } };
$deny = static function (Closure $fn): void {
	try { $fn(); } catch (InvalidArgumentException) { return; }
	throw new RuntimeException('Invalid static IPv6 ownership unexpectedly succeeded.');
};
$require(StaticIpv6::fromDocument($doc) === null && NeighborDiscovery::fromDocument($doc) === null);
StaticIpv6::save($doc, '2001:DB8:1::1/64', 'fd12:2::8/64', 'FE80::1');
$policy = StaticIpv6::fromDocument($doc);
$require($policy->lan === '2001:db8:1::1' && $policy->wan === 'fd12:2::8' && $policy->scopedGateway() === 'fe80::1%em1');
$bytes = $doc->saveXML();
StaticIpv6::save($doc, '2001:0db8:1::1/64', 'fd12:2::8/64', 'fe80::1');
$require($doc->saveXML() === $bytes && str_contains($bytes, '<ipaddr>dhcp</ipaddr>'));
$nd = NeighborDiscovery::fromDocument($doc);
$input = $nd->input();
$require(NeighborDiscovery::fromInput($input)->render() === $nd->render());
$require(substr_count($nd->render(), ' no state') === 38 && !str_contains($nd->render(), ' from any') && !str_contains($nd->render(), ' to any'));
$require(str_contains($nd->render(), 'from :: to ff02::1:ff00:0/104 icmp6-type neighbrsol'));
foreach ([
	['::1/64', 'fd12:2::8/64', 'fe80::1'], ['2001:db8:1::/64', 'fd12:2::8/64', 'fe80::1'],
	['2001:db8:1::1/63', 'fd12:2::8/64', 'fe80::1'], ['2001:db8:1::1/64', '2001:db8:1::2/64', 'fe80::1'],
	['2001:db8:1::1/64', 'fd12:2::8/64', 'fd12:2::8'], ['2001:db8:1::1/64', 'fd12:2::8/64', '2001:db8::7'],
	['2001:db8:1::1/64', 'fd12:2::8/64', 'fe80::1%em9'], ['2001:db8:1::1/64', 'fd12:2::8/64', 'ff02::1'],
] as $bad) {
	$deny(fn() => StaticIpv6::save($doc, ...$bad));
}
$require($bytes === $doc->saveXML());
foreach ([
	str_replace('<ipaddr>dhcp', '<ipaddrv6>dhcp6</ipaddrv6><ipaddr>dhcp', $xml),
	str_replace('<if>em1', '<gatewayv6>OTHER</gatewayv6><if>em1', $xml),
	str_replace('<if>em1', '<if>em0', $xml),
	str_replace('<wan><enable/>', '<wan><disabled/>', $xml),
	str_replace('</interfaces>', '<opt><ipaddrv6>track6</ipaddrv6></opt></interfaces>', $xml),
	str_replace('</freesense>', '<gateways><defaultgw6>WAN_DYNAMIC</defaultgw6></gateways></freesense>', $xml),
] as $foreign) {
	$other = ConfigurationDocument::parse($foreign);
	$before = $other->saveXML();
	StaticIpv6::clear($other);
	$require($other->saveXML() === $before);
	$deny(fn() => StaticIpv6::save($other, '2001:db8:1::1/64', 'fd12:2::8/64', 'fd12:2::1'));
}
foreach (['<routing6/>','<routing6><enable>yes</enable></routing6>','<routing6 xmlns="other"><enable/></routing6>'] as $bad) {
	$deny(fn() => StaticIpv6::fromDocument(ConfigurationDocument::parse(str_replace('</freesense>', $bad . '</freesense>', $xml))));
}
foreach (['2001:0db8:1::/64','2001:db8:1::1/64','2001:db8:1::/63','::/0','fd12:2::/64'] as $network) {
	$bad = $input;
	$bad['lan']['network'] = $network;
	$deny(fn() => NeighborDiscovery::fromInput($bad));
}
$deny(fn() => NeighborDiscovery::fromInput($input + ['other' => []]));
$deny(fn() => NeighborDiscovery::fromInput(['lan' => $input['wan'], 'wan' => $input['wan']]));
$deny(fn() => NeighborDiscovery::fromInput(['lan' => ['device' => 'em0 any', 'network' => '2001:db8::/64'], 'wan' => $input['wan']]));
StaticIpv6::clear($doc);
StaticIpv6::clear($doc);
$require($doc->saveXML() === ConfigurationDocument::parse($xml)->saveXML() && NeighborDiscovery::fromDocument($doc) === null);
echo "Static IPv6 draft, ownership, gateway scope and closed Neighbor Discovery inputs passed.\n";
