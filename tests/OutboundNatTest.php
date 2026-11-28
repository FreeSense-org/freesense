<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Nat\OutboundMappings;
use FreeSense\Firewall\Nat\OutboundNat;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';

function verifyNat(bool $condition, string $reason): void {
	if (!$condition) {
		throw new RuntimeException($reason);
	}
}

$directory = sys_get_temp_dir() . '/freesense-outbound-nat-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	putenv('FREESENSE_CONFIG_DIR=' . $directory);
	$cli = static fn(array $args): CommandOutput => CommandOutput::read(
		[PHP_BINARY, dirname(__DIR__) . '/src/usr/local/sbin/freesense-firewall', ...$args]);
	$wan = '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr></wan>';
	$lan = '<lan><enable/><if>em0</if><ipaddr>192.0.2.65</ipaddr><subnet>26</subnet></lan>';
	$fixture = static fn(string $interfaces, string $nat = ''): string => '<freesense format="2.0">'
		. '<system><hostname>preserve</hostname></system><interfaces>' . $interfaces . '</interfaces>' . $nat . '</freesense>';
	$store->save($fixture($lan . $wan));
	// A fresh install with an unplugged WAN must still load its policy: only a static WAN needs an observed address.
$nat = new OutboundNat('em0', '192.0.2.0/24');
verifyNat(!$nat->lacksAddress(['em0' => ['inet' => []]], 'em0'), 'A DHCP WAN without a lease refused the policy.');
verifyNat($nat->lacksAddress(['em0' => ['inet' => []]], null), 'A static WAN without its address was accepted.');
verifyNat(!$nat->lacksAddress(['em0' => ['inet' => [['address' => '198.51.100.2', 'prefix' => 24]]]], null), 'An addressed WAN was refused.');
$off = OutboundNat::revision('disabled');
	$on = OutboundNat::revision('automatic');
	$initial = json_decode($cli(['nat'])->stdout, true, flags: JSON_THROW_ON_ERROR);
	verifyNat($initial === ['revision' => $off, 'mode' => 'disabled'], 'Existing configurations must keep translation disabled.');
	$set = $cli(['nat-set', $off, 'automatic']);
	verifyNat($set->exitCode === 0 && json_decode($set->stdout, true) === ['revision' => $on, 'mode' => 'automatic'],
		'Failed to commit automatic translation.');
	$line = "nat on em1 inet from 192.0.2.64/26 to any -> (em1) port 1024:65535\n";
	$preview = SavedCandidate::fromDocument($store->document());
	verifyNat(withoutHostDefaults($preview->text) === $line . "block drop all\npass quick on lo0 all\n" && $cli(['preview-saved'])->stdout === $preview->text,
		'Translation must precede filtering and derive the aligned LAN network.');
	$saved = $store->read();
	$history = $store->recentBackups();
	verifyNat($cli(['nat-set', $on, 'automatic'])->exitCode === 0 && $saved === $store->read() && $history === $store->recentBackups(),
		'An equivalent NAT edit changed configuration history.');
	verifyNat($cli(['nat-set', $off, 'disabled'])->exitCode === 75 && $saved === $store->read(), 'Stale NAT edit overwrote settings.');
	verifyNat($cli(['nat-set', $on, 'disabled'])->exitCode === 0, 'Failed to disable translation.');
	verifyNat(withoutHostDefaults(SavedCandidate::fromDocument($store->document())->text) === "block drop all\npass quick on lo0 all\n"
		&& str_contains($store->read(), '<hostname>preserve</hostname>'),
		'Disabling translation lost unrelated data or retained a NAT rule.');
	foreach ([$lan, $lan . str_replace('<enable/>', '', $wan), $lan . $wan . $wan,
		str_replace('em1', 'em0', $lan . $wan), str_replace('192.0.2.65', 'dhcp', $lan . $wan),
		str_replace('192.0.2.65', '192.0.2.64', $lan . $wan)] as $interfaces) {
		$xml = $fixture($interfaces);
		$store->save($xml);
		verifyNat($cli(['nat-set', $off, 'automatic'])->exitCode !== 0 && $store->read() === $xml,
			'Automatic NAT accepted an invalid assignment or source network.');
	}
	foreach (['<nat/>', '<nat><outbound><mode>unrecognized</mode></outbound></nat>',
		'<nat><outbound><mode>automatic</mode><rule/></outbound></nat>',
		'<nat><outbound><mode>automatic</mode></outbound></nat><nat/>'] as $unknown) {
		$xml = $fixture($lan . $wan, $unknown);
		$store->save($xml);
		verifyNat($cli(['preview-saved'])->exitCode !== 0 && $cli(['nat-set', $on, 'disabled'])->exitCode !== 0
			&& $store->read() === $xml, 'Unsupported NAT policy was silently ignored or replaced.');
	}
} finally {
	foreach (array_diff(scandir($directory), ['.', '..']) as $name) {
		unlink($directory . '/' . $name);
	}
	rmdir($directory);
}
echo "Outbound NAT revision, WAN binding, source network and complete candidate verified.\n";

// 1.2 automatic outbound NAT: every internal network on every uplink; mappings name an uplink; a WAN without IPv4 has none.
$multi = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>'
	. '<opt1><enable/><if>em2</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></opt1>'
	. '<opt2><enable/><if>em3</if><ipaddr>203.0.113.1</ipaddr><subnet>24</subnet></opt2></interfaces></freesense>');
$plan = OutboundNat::plan($multi, 'automatic', InterfaceBinding::forRole($multi, 'lan'), []);
$text = OutboundNat::fromInput($plan)->render();
verifyNat($text === "nat on em1 inet from 192.0.2.0/24 to any -> (em1) port 1024:65535\n"
	. "nat on em1 inet from 203.0.113.0/24 to any -> (em1) port 1024:65535\n"
	. "nat on em2 inet from 192.0.2.0/24 to any -> (em2) port 1024:65535\n"
	. "nat on em2 inet from 203.0.113.0/24 to any -> (em2) port 1024:65535\n", 'Multi-WAN automatic NAT: ' . $text);
$row = ['id' => str_repeat('a', 32), 'enabled' => true, 'action' => 'nat', 'protocol' => 'any', 'source' => '192.0.2.0/24', 'destination' => 'any', 'interface' => 'opt1'];
$manual = OutboundNat::fromInput(OutboundNat::plan($multi, 'manual', InterfaceBinding::forRole($multi, 'lan'), OutboundMappings::normalize([$row])));
verifyNat($manual->render() === "nat on em2 inet from 192.0.2.0/24 to any -> (em2) port 1024:65535\n", 'Manual mapping on an uplink: ' . $manual->render());
$none = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddrv6>dhcp6</ipaddrv6></wan></interfaces></freesense>');
verifyNat(OutboundNat::plan($none, 'automatic', InterfaceBinding::forRole($none, 'lan'), []) === null, 'A WAN without IPv4 got automatic NAT.');
echo "Multi-WAN outbound NAT verified.\n";
