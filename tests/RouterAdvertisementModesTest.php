<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Pinned services_radvd.php Router Modes and options: radvd flags per mode, intervals, lifetimes, PREF64, extra RA subnets, RDNSS/DNSSL
 * sources, pinned validation, storage under dhcpdv6/lan with the 1.2 names, and the 1.2 import draft. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisement as Advertisement;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisementOptions as Options;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function raCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function raRefused(string $field, Closure $run): void {
	try {
		$run();
	} catch (InvalidField $error) {
		raCheck($error->field === $field, "Expected $field, got {$error->field}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("Accepted an invalid $field.");
}

$fresh = static function (string $extra = ''): DOMDocument {
	$doc = ConfigurationDocument::parse('<freesense format="2.0"><system><domain>home.example</domain></system><interfaces><lan><enable/><if>em0</if></lan>'
		. '<wan><enable/><if>em1</if></wan></interfaces>' . $extra . '</freesense>');
	StaticIpv6::save($doc, '2001:db8:10::1/64', '2001:db8:20::1/64', '2001:db8:20::2');
	return $doc;
};
$observe = static fn(string $device): string => 'fe80::12';
$options = static fn(array $over = []): array => $over + ['validLifetime' => '', 'preferredLifetime' => '', 'minInterval' => '', 'maxInterval' => '',
	'routerLifetime' => '', 'pref64' => false, 'pref64Prefix' => '', 'pref64Lifetime' => '', 'subnets' => [], 'dnsEnabled' => true,
	'mirrorDhcp6' => false, 'domainSearchList' => ''];

// Flags and prefix options per mode (pinned services_radvd_configure()).
$expected = [
	'router' => ['AdvManagedFlag off;', 'AdvOtherConfigFlag off;', 'AdvOnLink off;', 'AdvAutonomous off;'],
	'unmanaged' => ['AdvManagedFlag off;', 'AdvOtherConfigFlag off;', 'AdvOnLink on;', 'AdvAutonomous on;'],
	'managed' => ['AdvManagedFlag on;', 'AdvOtherConfigFlag on;', 'AdvOnLink on;', 'AdvAutonomous off;'],
	'assist' => ['AdvManagedFlag on;', 'AdvOtherConfigFlag on;', 'AdvOnLink on;', 'AdvAutonomous on;'],
	'stateless_dhcp' => ['AdvManagedFlag off;', 'AdvOtherConfigFlag on;', 'AdvOnLink on;', 'AdvAutonomous on;'],
];
foreach ($expected as $mode => $lines) {
	$doc = $fresh();
	Advertisement::edit($doc, Advertisement::snapshot($doc)['revision'], $mode, 'normal', [], $observe, $options());
	$text = Advertisement::fromDocument($doc)->render();
	foreach ([...$lines, 'MinRtrAdvInterval 200;', 'MaxRtrAdvInterval 600;', 'AdvDefaultLifetime 1800;', 'AdvValidLifetime 86400;',
		'AdvPreferredLifetime 14400;', 'DNSSL home.example { AdvDNSSLLifetime 1800; };'] as $line) {
		raCheck(str_contains($text, $line), "$mode lacks $line:\n$text");
	}
	raCheck(str_contains($doc->saveXML(), "<ramode>$mode</ramode>") && str_contains($doc->saveXML(), '<rapriority>medium</rapriority>'),
		'The mode is stored with the pinned names in dhcpdv6/lan.');
}
$disabled = $fresh();
Advertisement::edit($disabled, Advertisement::snapshot($disabled)['revision'], 'disabled', 'low', [], $observe, $options());
try {
	Advertisement::fromDocument($disabled)->render();
	throw new LogicException('A disabled advertisement rendered radvd configuration.');
} catch (DomainException) {
}

// Options: intervals, lifetimes, PREF64, subnets, DNS.
$doc = $fresh('<unbound><enable/></unbound>');
$saved = Advertisement::edit($doc, Advertisement::snapshot($doc)['revision'], 'assist', 'high', [], $observe, $options([
	'validLifetime' => '86400', 'preferredLifetime' => '3600', 'minInterval' => '30', 'maxInterval' => '100', 'routerLifetime' => '900',
	'pref64' => true, 'pref64Lifetime' => '600', 'subnets' => ['2001:db8:99::/64'], 'domainSearchList' => 'a.example;b.example']));
$text = Advertisement::fromDocument($doc)->render();
foreach (['MinRtrAdvInterval 30;', 'MaxRtrAdvInterval 100;', 'AdvDefaultLifetime 900;', 'AdvPreferredLifetime 3600;',
	'nat64prefix 64:ff9b::/96 { AdvValidLifetime 600; };', 'prefix 2001:db8:99::/64 {', 'RDNSS 2001:db8:10::1 { AdvRDNSSLifetime 300; FlushRDNSS on; };',
	'DNSSL home.example a.example b.example { AdvDNSSLLifetime 300; };', 'AdvDefaultPreference high;'] as $line) {
	raCheck(str_contains($text, $line), "Options lack $line:\n$text");
}
raCheck($saved['minInterval'] === '30' && $saved['subnets'] === ['2001:db8:99::/64'] && $saved['pref64'] === true, 'The snapshot returns the options.');
foreach (['<ravalidlifetime>86400</ravalidlifetime>', '<raminrtradvinterval>30</raminrtradvinterval>', '<pref64><enable/><lifetime>600</lifetime></pref64>',
	'<subnets><item>2001:db8:99::/64</item></subnets>', '<radvd-dns>enabled</radvd-dns>', '<radomainsearchlist>a.example;b.example</radomainsearchlist>'] as $part) {
	raCheck(str_contains($doc->saveXML(), $part), "Missing pinned element $part");
}
// Mirror DHCPv6 DNS and disabled DNS.
$mirror = $fresh('<dhcpdv6><lan><dnsserver>2001:db8::53</dnsserver><domain>lan.example</domain></lan></dhcpdv6>');
Advertisement::edit($mirror, Advertisement::snapshot($mirror)['revision'], 'managed', 'normal', ['fd00::53'], $observe, $options(['mirrorDhcp6' => true]));
$text = Advertisement::fromDocument($mirror)->render();
raCheck(str_contains($text, 'RDNSS 2001:db8::53 ') && str_contains($text, 'DNSSL lan.example {'), 'Mirrored DHCPv6 DNS and domain.');
raCheck(str_contains($mirror->saveXML(), '<dnsserver>2001:db8::53</dnsserver>'), 'The DHCPv6 fields of the record stay.');
$off = $fresh();
Advertisement::edit($off, Advertisement::snapshot($off)['revision'], 'unmanaged', 'normal', ['fd00::53'], $observe, $options(['dnsEnabled' => false]));
raCheck(!str_contains(Advertisement::fromDocument($off)->render(), 'RDNSS') && str_contains($off->saveXML(), '<radvd-dns>disabled</radvd-dns>'), 'DNS off.');

// Pinned validation.
foreach ([['validLifetime', ['validLifetime' => '3600']], ['minInterval', ['minInterval' => '2']], ['minInterval', ['minInterval' => '500', 'maxInterval' => '600']],
	['maxInterval', ['maxInterval' => '1900']], ['routerLifetime', ['routerLifetime' => '9001']], ['validLifetime', ['validLifetime' => '7200', 'preferredLifetime' => '9000']],
	['pref64Prefix', ['pref64Prefix' => '2001:db8::/65']], ['pref64Lifetime', ['pref64Lifetime' => '70000']], ['domainSearchList', ['domainSearchList' => 'bad_domain!']],
	['subnets', ['subnets' => ['192.0.2.0/24']]], ['validLifetime', ['validLifetime' => 'x']]] as [$field, $over]) {
	raRefused($field, fn() => Options::fromFields($options($over)));
}

// A 1.2 import: the settings live in dhcpdv6/lan and show as an unsaved draft.
$import = $fresh('<dhcpdv6><lan><ramode>stateless_dhcp</ramode><rapriority>high</rapriority><radnsserver>2001:db8::53</radnsserver>'
	. '<ramaxrtradvinterval>300</ramaxrtradvinterval></lan></dhcpdv6>');
$draft = Advertisement::snapshot($import);
raCheck($draft['imported'] && $draft['mode'] === 'stateless_dhcp' && $draft['priority'] === 'high' && $draft['dns'] === ['2001:db8::53']
	&& $draft['maxInterval'] === '300' && $draft['active'] === 'disabled', 'The 1.2 import shows its Router Advertisement draft.');

// AdvLinkMTU: the configured interface MTU (pinned get_interface_mtu()).
$mtuDoc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><mtu>1492</mtu></lan>'
	. '<wan><enable/><if>em1</if></wan></interfaces></freesense>');
StaticIpv6::save($mtuDoc, '2001:db8:10::1/64', '2001:db8:20::1/64', '2001:db8:20::2');
Advertisement::edit($mtuDoc, Advertisement::snapshot($mtuDoc)['revision'], 'unmanaged', 'normal', [], $observe, $options());
raCheck(str_contains(Advertisement::fromDocument($mtuDoc)->render(), "\tAdvLinkMTU 1492;"), 'The interface MTU is advertised.');

// Aliases as RA subnets: stored like the pinned page, not advertised (pinned radvd only writes literal subnets).
$aliasDoc = $fresh('<aliases><alias><name>ra_extra</name><type>network</type><address>2001:db8:77::/64</address></alias></aliases>');
Advertisement::edit($aliasDoc, Advertisement::snapshot($aliasDoc)['revision'], 'unmanaged', 'normal', [], $observe,
	$options(['subnets' => ['ra_extra', '2001:db8:99::/64']]));
$text = Advertisement::fromDocument($aliasDoc)->render();
raCheck(str_contains($aliasDoc->saveXML(), '<item>ra_extra</item>') && !str_contains($text, 'ra_extra') && str_contains($text, 'prefix 2001:db8:99::/64 {'),
	'An alias is stored but only literal subnets are advertised.');
raRefused('subnets', fn() => Options::fromFields($options(['subnets' => ['no_such_alias']]), $aliasDoc));

// Per-interface settings: the LAN element keeps its role-less format; the firewall permit holds one link per approved interface.
raCheck(!str_contains($aliasDoc->saveXML(), 'role="lan"') && Advertisement::savedRoles($aliasDoc) === ['lan'], 'The LAN binding keeps its format.');
$two = \FreeSense\Firewall\Automatic\RouterAdvertisementPermit::fromInput(['links' => [
	['device' => 'em0', 'network' => '2001:db8:10::/64', 'source' => 'fe80::12'],
	['device' => 'em2', 'network' => Advertisement::TRACKED, 'source' => 'fe80::34']], 'configuration' => str_repeat('a', 64)]);
$rules = $two->render();
raCheck(substr_count($rules, 'icmp6-type routeradv no state') === 6 && str_contains($rules, 'from fe80::34 to (em2:network) icmp6-type routeradv')
	&& count($two->links()) === 2, 'Two approved interfaces get their own RS/RA grants.');
$one = \FreeSense\Firewall\Automatic\RouterAdvertisementPermit::fromInput(['device' => 'em0', 'network' => '2001:db8:10::/64', 'source' => 'fe80::12',
	'configuration' => str_repeat('b', 64)]);
raCheck(array_keys($one->input) === ['device', 'network', 'source', 'configuration'] && count($one->links()) === 1, 'A single approval keeps the flat input.');
try {
	\FreeSense\Firewall\Automatic\RouterAdvertisementPermit::fromInput(['links' => [['device' => 'em0', 'network' => '2001:db8:10::/64', 'source' => 'fe80::12'],
		['device' => 'em0', 'network' => '2001:db8:10::/64', 'source' => 'fe80::12']], 'configuration' => str_repeat('c', 64)]);
	throw new LogicException('A repeated interface was approved twice.');
} catch (InvalidArgumentException) {
}
try {
	$two->requirePolicyLinks('em0', null);
	throw new LogicException('A LAN link without confirmed Neighbor Discovery was accepted.');
} catch (InvalidArgumentException) {
}
echo "RouterAdvertisementModesTest passed\n";
