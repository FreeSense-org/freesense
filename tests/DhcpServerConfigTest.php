<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dhcp\ServerConfig;
use FreeSense\Network\Interfaces\InterfaceSnapshot;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

$lan = '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>';
$wan = '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>';
$live = "em0: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tinet 192.0.2.1/24\n";
$range = '<range><from>192.0.2.10</from><to>192.0.2.20</to></range>';
$wrap = fn(string $fields) => "<dhcpd><lan>$fields</lan></dhcpd>";
$compile = fn(string $section, string $other = '', ?string $state = null, ?string $bindings = null) =>
	ServerConfig::fromDocument(ConfigurationDocument::parse('<freesense format="2.0"><interfaces>' .
		($bindings ?? $lan) . "</interfaces>$section$other</freesense>"), IfconfigFixture::snapshot($state ?? $live));
$policy = fn(ServerConfig $config) => json_decode($config->render('/var/db/freesense-dhcp4/leases.csv'), true, flags: JSON_THROW_ON_ERROR)['Dhcp4'];
$options = fn(array $data) => array_column($data['subnet4'][0]['option-data'], 'data', 'name');
$deny = function (Closure $fn): void {
	try {
		$fn();
		throw new RuntimeException('Accepted an invalid DHCPv4 configuration.');
	} catch (InvalidArgumentException) {
	}
};
if ($compile('') !== null || $compile('<dhcpd/>') !== null || $compile($wrap($range), bindings: '') !== null) {
	throw new RuntimeException('An unconfigured or disabled DHCP server must stay off.');
}
$base = '<enable/>' . $range;
$server = $compile($wrap($base));
$basic = $policy($server);
if ($server->listeners() !== [['interface' => 'lan', 'device' => 'em0', 'address' => '192.0.2.1', 'id' => 1]]
	|| $basic['interfaces-config']['interfaces'] !== ['em0'] || $basic['subnet4'][0] !== [
		'id' => 1, 'interface' => 'em0', 'subnet' => '192.0.2.0/24',
		'pools' => [['pool' => '192.0.2.10 - 192.0.2.20']], 'option-data' => [],
		'valid-lifetime' => 7200, 'max-valid-lifetime' => 86400]
	|| $basic['lease-database']['name'] !== '/var/db/freesense-dhcp4/leases.csv'
	|| $basic['control-sockets'] !== [['socket-type' => 'unix', 'socket-name' => '/var/db/freesense-dhcp4/control.sock']]) {
	throw new RuntimeException('The default DHCP projection changed.');
}
$resolver = '<unbound><enable/><active_interface>lo0,lan</active_interface></unbound>';
$dns = '<system><dnsserver>2001:db8::1</dnsserver><dnsserver>198.51.100.18</dnsserver></system>';
$auto = $options($policy($compile($wrap($base), $resolver . $dns, bindings: $lan . $wan)));
$custom = $policy($compile($wrap($base . '<gateway>192.0.2.2</gateway><dnsserver>198.51.100.10</dnsserver>'
	. '<dnsserver>198.51.100.8</dnsserver><defaultleasetime>40</defaultleasetime><maxleasetime>900</maxleasetime>'), $resolver));
$isolated = $options($policy($compile($wrap($base . '<gateway>none</gateway>'), '<unbound><enable/></unbound>' . $dns, bindings: $lan . $wan)));
$system = $options($policy($compile($wrap($base), '<system><domain>example.net</domain></system>')));
if (($system['domain-name'] ?? null) !== 'example.net') {
	throw new RuntimeException('DHCP clients get the system domain, as 1.2 sent it.');
}
if ($auto !== ['routers' => '192.0.2.1', 'domain-name-servers' => '192.0.2.1']
	|| $options($custom) !== ['routers' => '192.0.2.2', 'domain-name-servers' => '198.51.100.10, 198.51.100.8']
	|| $custom['subnet4'][0]['valid-lifetime'] !== 40 || $custom['subnet4'][0]['max-valid-lifetime'] !== 900
	|| $isolated !== ['domain-name-servers' => '198.51.100.18']) {
	throw new RuntimeException('Explicit, implicit or omitted DHCP service options changed.');
}
foreach ([
	'192.0.2.0', '192.0.2.255', '192.0.2.1', '192.0.3.12', '192.0.2.21', '127.0.0.3', '224.0.0.5', '2001:db8::2',
] as $from) {
	$deny(fn() => $compile($wrap(str_replace('192.0.2.10', $from, $base))));
}
foreach (['<gateway>192.0.2.255</gateway>', '<gateway>198.51.100.1</gateway>', '<gateway>192.0.2.15</gateway>',
	'<dnsserver>192.0.2.10</dnsserver>', '<dnsserver>2001:db8::1</dnsserver>', '<dnsserver>127.0.0.1</dnsserver>',
	str_repeat('<dnsserver>192.0.2.7</dnsserver>', 2), '<enable/>', '<pool/>', '<custom_kea_config>!</custom_kea_config><custom_kea_config/>',
	'<maxleasetime>7000</maxleasetime>', '<defaultleasetime>0</defaultleasetime>', '<maxleasetime>4294967296</maxleasetime>',
	'<maxleasetime>x</maxleasetime>', '<defaultleasetime> 60</defaultleasetime>'] as $bad) {
	$deny(fn() => $compile($wrap($base . $bad)));
}
foreach (['<dhcpd xmlns="urn:x"/>', $wrap($base) . $wrap($base), '<dhcpd><wan><enable/></wan></dhcpd>',
	$wrap('<enable>x</enable>' . $range), $wrap('<enable/><range><to>192.0.2.20</to></range>'),
	$wrap(str_replace('<to>', '<from>192.0.2.10</from><to>', $base)),
	$wrap(str_replace('<to>', '<to value="1">', $base)), $wrap(str_replace('<from>', '<from><other/>', $base))] as $bad) {
	$deny(fn() => $compile($bad));
}
foreach (['', str_replace('UP,', '', $live), str_replace('UP,', 'UP,LOOPBACK,', $live),
	str_replace('/24', '/25', $live), $live . "\tinet 192.0.2.20/24\n"] as $state) {
	$deny(fn() => $compile($wrap($base), state: $state));
}
foreach (['leases.csv', '/tmp/../leases.csv', '/tmp/leases.json', '/tmp/' . str_repeat('a', 100) . '/leases.csv'] as $badPath) {
	$deny(fn() => $server->render($badPath));
}
if ($policy($compile($wrap(str_replace('192.0.2.20', '192.0.2.10', $base))))['subnet4'][0]['pools'][0]['pool']
	!== '192.0.2.10 - 192.0.2.10') {
	throw new RuntimeException('A DHCP pool may contain exactly one available host.');
}
echo "DHCPv4 binding, inclusive pool, reserved hosts, DNS, router, lifetimes, control path and configuration validation passed.\n";
