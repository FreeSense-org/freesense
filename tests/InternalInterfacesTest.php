<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Shared configuration choices and activation checks for internal network services. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function checkLinks(bool $result, string $message): void {
	if (!$result) {
		throw new RuntimeException($message);
	}
}
function refuseLinks(callable $attempt): void {
	try {
		$attempt();
	} catch (InvalidArgumentException) {
		return;
	}
	throw new RuntimeException('Invalid internal network selection was accepted.');
}
function linksDoc(string $interfaces): DOMDocument {
	return ConfigurationDocument::parse('<freesense format="2.0"><interfaces>' . $interfaces . '</interfaces></freesense>');
}

$lan = '<lan><enable/><if>em0</if></lan>';
$wan = '<wan><enable/><if>ix0</if></wan>';
$opt = '<opt5><enable/><if>ix2</if><device>vlan12</device></opt5>';
$doc = linksDoc($opt . $wan . '<opt3><if>em3</if></opt3>' . $lan . '<opt1><enable/><if>epair2a</if></opt1>');
$reserved = clone $doc;
InterfaceBinding::assignOpt($reserved, 'opt2', 'tun_wg0');
checkLinks(InterfaceBinding::forRole($reserved, 'opt2')->device === 'tun_wg0', 'OPT reservation failed.');
$xml = $reserved->saveXML();
InterfaceBinding::assignOpt($reserved, 'opt2', 'tun_wg0');
foreach ([['opt2','em7'], ['opt6','tun_wg0'], ['opt7','ix2'], ['opt3','em3'], ['lan','ix3'], ['opt4','lo0']] as [$role, $device]) {
	refuseLinks(fn () => InterfaceBinding::assignOpt($reserved, $role, $device));
}
checkLinks($reserved->saveXML() === $xml, 'An existing assignment changed during retry or refusal.');
$live = IfconfigFixture::snapshot("vlan12: flags=8843<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n"
	. "em0: flags=8843<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n"
	. "epair2a: flags=8043<UP,BROADCAST,RUNNING> mtu 1500\n"
	. "ix0: flags=8843<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n");
checkLinks(InterfaceBinding::internalAssignments($doc) === ['opt5' => 'vlan12', 'lan' => 'em0', 'opt1' => 'epair2a'],
	'Available internal choices should follow assignment order.');
checkLinks(InterfaceBinding::internalDevices($doc, []) === [], 'An empty selection must resolve to nothing.');
checkLinks(InterfaceBinding::internalDevices($doc, ['lan', 'opt5'], $live, requireMulticast: true) === ['em0', 'vlan12'],
	'Requested order and logical device override must be preserved.');
checkLinks(InterfaceBinding::internalDevices($doc, ['opt1'], $live) === ['epair2a'], 'The caller may omit the multicast requirement.');
checkLinks(InterfaceBinding::forRole($doc, 'lan')->device === 'em0' && InterfaceBinding::forRole($doc, 'wan')->device === 'ix0',
	'Existing firewall assignments changed.');
checkLinks(InterfaceBinding::forRole($doc, 'opt5')->device === 'vlan12', 'An enabled OPT must resolve its device override.');
refuseLinks(fn () => InterfaceBinding::forRole($doc, 'opt3'));
foreach ([['wan'], ['opt5', 'wan'], ['vlan12'], ['lan', 'lan'], ['opt3'], ['opt9'], [0 => 'lan', 2 => 'opt1'],
	['opt1 | /freesense/interfaces/wan'], ['OPT1'], ['opt01'], ['opt0'], ['lo0'], [false], [['lan']]] as $bad) {
	refuseLinks(fn () => InterfaceBinding::internalDevices($doc, $bad));
}
checkLinks(InterfaceBinding::validInternalRole('opt' . str_repeat('9', 29)), 'The 32-byte canonical role must fit.');
foreach (['opt' . str_repeat('9', 30), "lan\n", "opt1\0", 'opt-1', 'lan1', 'opt'] as $bad) {
	checkLinks(!InterfaceBinding::validInternalRole($bad), 'Invalid role grammar.');
}
refuseLinks(fn () => InterfaceBinding::internalDevices($doc, ['lan'], null, true));
refuseLinks(fn () => InterfaceBinding::internalDevices($doc, ['opt1'], $live, true));
foreach (["", "vlan12: flags=8000<MULTICAST> mtu 1500\n", "vlan12: flags=8049<UP,LOOPBACK,MULTICAST> mtu 1500\n"] as $observation) {
	refuseLinks(fn () => InterfaceBinding::internalDevices($doc, ['opt5'], IfconfigFixture::snapshot($observation)));
}
foreach (['<wan><if> ix2 </if></wan>', '<wan><if>em9</if><device>vlan12</device></wan>',
	'<opt2><disabled/><if>ix2</if></opt2>', '<opt5><enable/><if>em3</if></opt5>'] as $other) {
	$ambiguous = linksDoc($lan . $opt . $other);
	checkLinks(InterfaceBinding::internalAssignments($ambiguous) === ['lan' => 'em0'], 'A contested port was offered.');
	refuseLinks(fn () => InterfaceBinding::internalDevices($ambiguous, ['lan','opt5']));
}
foreach (['<enable/><disabled/><if>em9</if>', '<enable/><if>lo0</if>', '<enable/><if>em9</if><if>em8</if>',
	'<enable/><enable/><if>em9</if>', '<enable/><if>em9</if><device><field/></device>'] as $fields) {
	$unavailable = linksDoc($lan . '<opt2>' . $fields . '</opt2>');
	checkLinks(InterfaceBinding::internalAssignments($unavailable) === ['lan' => 'em0'], 'An invalid assignment was offered.');
	refuseLinks(fn () => InterfaceBinding::internalDevices($unavailable, ['opt2']));
}
checkLinks(InterfaceBinding::internalAssignments(ConfigurationDocument::parse('<freesense format="2.0"/>')) === [],
	'A fresh configuration must offer an empty role selection.');
$duplicate = ConfigurationDocument::parse('<freesense format="2.0"><interfaces>' . $lan . '</interfaces><interfaces/></freesense>');
refuseLinks(fn () => InterfaceBinding::internalAssignments($duplicate));
refuseLinks(fn () => InterfaceBinding::forRole($duplicate, 'lan'));
foreach (['<gateway>gw2</gateway>', '<gatewayv6>gw6</gatewayv6>', '<upstream4>192.0.2.1</upstream4>',
	'<upstream6>fe80::1</upstream6>', '<ipaddr>dhcp</ipaddr>', '<ipaddr>pppoe</ipaddr>', '<ipaddrv6>dhcp6</ipaddrv6>',
	'<ipaddrv6>slaac</ipaddrv6>', '<device>gre0</device>'] as $fields) {
	$upstream = linksDoc($lan . '<opt8><enable/><if>em8</if>' . $fields . '</opt8>');
	checkLinks(InterfaceBinding::internalAssignments($upstream) === ['lan' => 'em0'], 'An upstream role was offered to a relay.');
	refuseLinks(fn () => InterfaceBinding::internalDevices($upstream, ['opt8']));
}
echo "InternalInterfacesTest OK\n";
