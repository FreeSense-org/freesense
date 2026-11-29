<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* CARP and aliases on CARP: 1.2 shape and checks, rendered commands, maintenance mode, firewall permit, HA sync and import. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;
use FreeSense\Firewall\Automatic\HostDefaults;
use FreeSense\Http\Firewall\CarpStatusForm;
use FreeSense\Http\Firewall\VirtualIpForm;
use FreeSense\Network\VirtualIp\CarpStatus;
use FreeSense\Network\VirtualIp\VirtualIpService;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\System\CommandOutput;
use FreeSense\System\Ha\SyncPayload;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function carpCheck(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}
function carpRefused(callable $run, string $field, string $text): void {
	try {
		$run();
	} catch (FreeSense\Http\FormError $error) {
		carpCheck(isset($error->fields[$field]) && str_contains($error->fields[$field], $text), "Wrong refusal $field: " . $error->getMessage() . json_encode($error->fields));
		return;
	}
	throw new RuntimeException("Expected a refusal of $field.");
}

$dir = rtrim(sys_get_temp_dir(), '/') . '/fs-carp-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em1</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet></wan>'
		. '<lan><enable/><if>em0</if><ipaddr>192.0.2.2</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
	$allow = static function (): void {};
	$revision = static fn(): string => VirtualIps::draft($store->document())['revision'];
	$create = static fn(array $values): array => VirtualIpForm::Create->execute($store, ['revision' => $revision()] + $values, $allow);
	$carp = ['mode' => 'carp', 'role' => 'lan', 'address' => '192.0.2.1', 'subnet_bits' => '24', 'vhid' => '7', 'advbase' => '1', 'advskew' => '0',
		'password' => 'fixture pass', 'password_confirm' => 'fixture pass'];
	carpRefused(fn() => $create(['password_confirm' => 'other'] + $carp), 'password_confirm', 'must match');
	carpRefused(fn() => $create(['password' => '', 'password_confirm' => ''] + $carp), 'password', 'must be specified');
	carpRefused(fn() => $create(['advskew' => '255'] + $carp), 'advskew', 'between 0 and 254');
	$vip = $create($carp)['id'];
	carpRefused(fn() => $create(['address' => '192.0.2.9'] + $carp), 'vhid', 'already in use');
	$alias = $create(['mode' => 'ipalias', 'role' => '_vip' . $vip, 'address' => '192.0.2.10', 'subnet_bits' => '24', 'description' => 'Alias'])['id'];
	$xml = $store->read();
	carpCheck(str_contains($xml, '<virtualip><vip><mode>carp</mode><interface>lan</interface><vhid>7</vhid><advskew>0</advskew><advbase>1</advbase>'
		. "<password>fixture pass</password><uniqid>$vip</uniqid><type>single</type><subnet_bits>24</subnet_bits><subnet>192.0.2.1</subnet></vip>"), $xml);
	$shown = VirtualIpForm::listing($store, $store->document())->packet()['body']['data'];
	carpCheck(!str_contains(json_encode($shown), 'fixture pass') && !str_contains(json_encode(VirtualIps::choices($store->document())), 'fixture pass')
		&& isset($shown['interfaces']->{'_vip' . $vip}), 'The password reached a page, or the CARP parent is not offered.');
	// An edit with an empty password keeps the saved one; the parent cannot go while the alias uses it.
	VirtualIpForm::Edit->execute($store, ['revision' => $revision(), 'id' => $vip, 'password' => '', 'password_confirm' => '', 'advskew' => '10'] + $carp, $allow);
	carpCheck(str_contains($store->read(), '<advskew>10</advskew>') && str_contains($store->read(), 'fixture pass'), 'The password was not kept.');
	carpRefused(fn() => VirtualIpForm::Remove->execute($store, ['revision' => $revision(), 'id' => $vip], $allow), 'id', 'still uses');

	// A reference from another section keeps an address too.
	$referenced = ConfigurationDocument::parse(str_replace('</freesense>', "<openvpn><openvpn-server><interface>_vip$alias</interface></openvpn-server></openvpn></freesense>", $store->read()));
	try {
		VirtualIps::replace($referenced, VirtualIps::draft($referenced)['revision'], array_slice(VirtualIps::entries($referenced), 0, 1));
		carpCheck(false, 'A referenced virtual IP was removed.');
	} catch (InvalidArgumentException $error) {
		carpCheck(str_contains($error->getMessage(), 'openvpn'), $error->getMessage());
	}

	// Native commands against a fake kernel.
	$addresses = ['em0' => ['192.0.2.2' => 24], 'em1' => ['198.51.100.2' => 24]];
	$collector = IfconfigFixture::collector(static function () use (&$addresses): string {
		$text = '';
		foreach ($addresses as $device => $list) {
			$text .= "$device: flags=8843<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\tether 02:00:00:00:00:0" . substr($device, -1) . "\n";
			foreach ($list as $address => $bits) $text .= "\tinet $address/$bits\n";
		}
		return $text;
	});
	$ran = [];
	$command = static function (array $argv) use (&$ran, &$addresses): CommandOutput {
		$ran[] = implode(' ', array_map('basename', array_slice($argv, 0, 1))) . ' ' . implode(' ', array_slice($argv, 1));
		if (($argv[2] ?? '') === 'inet') {
			[$address, $bits] = array_pad(explode('/', $argv[3]), 2, '32');
			if ($argv[4] === 'alias') $addresses[$argv[1]][$address] = (int)$bits;
			else unset($addresses[$argv[1]][$address]);
		}
		return new CommandOutput(0, '');
	};
	// The firewall gate: nothing may run before it says yes, and a refusal leaves every address alone.
	$admitted = false;
	$gate = static function (DOMDocument $doc) use (&$admitted, &$ran): void {
		if (!$admitted) throw new ActivationConflict('Apply the firewall policy before using a CARP address.');
		$ran[] = 'gate';
	};
	$service = new VirtualIpService($store, $collector, $command, static fn(): string => '100.1', $gate);
	try {
		$service->apply($store->document(), $revision());
		carpCheck(false, 'A CARP address was applied without the firewall pass.');
	} catch (ActivationConflict) {}
	carpCheck($ran === [], 'Refusal still ran: ' . implode("\n", $ran));
	try {
		$service->start($store->document(), 4);
		carpCheck(false, 'Boot set a CARP address without the firewall pass.');
	} catch (ActivationConflict $error) {
		carpCheck(str_contains($error->getMessage(), 'wait for the firewall'), $error->getMessage());
	}
	carpCheck(preg_grep('/vhid/', $ran) === [], 'Refused boot set a VHID: ' . implode("\n", $ran));
	// The same boot, once the firewall is loaded, puts the waiting addresses on; only once.
	$admitted = true;
	carpCheck($service->resume($store->document()) && !$service->resume($store->document()), 'The deferred CARP addresses did not resume once.');
	carpCheck(isset($addresses['em0']['192.0.2.1'], $addresses['em0']['192.0.2.10']), 'Resume left an address out.');
	// A later boot with the gate open runs it before the first VHID.
	foreach (['192.0.2.1', '192.0.2.10'] as $gone) unset($addresses['em0'][$gone]);
	unlink($dir . '/virtual-ip-ownership.json');
	$ran = [];
	// Boot of a configuration that was never applied (an import) puts the saved list into effect.
	$service->start($store->document(), 4);
	carpCheck(($ran[0] ?? '') === 'gate', 'The gate did not come first: ' . implode("\n", $ran));
	$ran = array_values(array_diff($ran, ['gate']));
	carpCheck($ran === ['kldload -n carp', 'sysctl net.inet.carp.preempt=1 net.inet.carp.log=1', 'ifconfig em0 vhid 7 advskew 10 advbase 1 pass fixturepass',
		'ifconfig em0 inet 192.0.2.1/24 alias vhid 7', 'ifconfig em0 inet 192.0.2.10/24 alias vhid 7'], implode("\n", $ran));
	$ran = [];
	$service->apply($store->document(), $revision());
	carpCheck($ran === [], 'Idempotent apply: ' . implode("\n", $ran));

	// Maintenance mode only changes the advertisement; leaving it restores the saved skew.
	CarpStatusForm::Maintenance->execute($store, ['revision' => CarpStatusForm::revision($store->document()), 'enabled' => true], $allow, null, $service);
	carpCheck(str_contains($store->read(), '<virtualip_carp_maintenancemode') && in_array('ifconfig em0 vhid 7 advskew 254 advbase 1 pass fixturepass', $ran, true)
		&& !str_contains(implode("\n", $ran), 'alias'), implode("\n", $ran));
	$ran = [];
	CarpStatusForm::Maintenance->execute($store, ['revision' => CarpStatusForm::revision($store->document()), 'enabled' => false], $allow, null, $service);
	carpCheck(in_array('ifconfig em0 vhid 7 advskew 10 advbase 1 pass fixturepass', $ran, true), implode("\n", $ran));

	// Temporarily disable: aliases leave before the CARP address; enabling puts them back.
	$ran = [];
	$service->withdrawCarp();
	carpCheck($ran === ['ifconfig em0 inet 192.0.2.10 -alias', 'ifconfig em0 inet 192.0.2.1 -alias'], implode("\n", $ran));
	$service->restore($store->document());
	carpCheck(isset($addresses['em0']['192.0.2.1'], $addresses['em0']['192.0.2.10']), 'CARP addresses were not restored.');

	// State and standby, from the ifconfig carp lines.
	$status = new CarpStatus(static fn(array $argv): CommandOutput => new CommandOutput(0, "em0: flags=1\n\tcarp: BACKUP vhid 7 advbase 1 advskew 10\n"));
	carpCheck($status->standby($store->document(), '_vip' . $vip) && $status->standby($store->document(), 'lan|192.0.2.10')
		&& !$status->standby($store->document(), 'wan'), 'Standby of a CARP bound service.');

	// The firewall passes the peer's advertisements.
	$rules = HostDefaults::fromDocument($store->document())->blocks(DefaultRuleLogging::fromDocument($store->document()));
	carpCheck(str_contains($rules, 'quick proto carp from (self) to any') && str_contains($rules, 'quick proto carp all no state'), $rules);

	// HA sync: CARP and aliases on CARP travel with a higher skew; the receiver keeps its own other addresses.
	$store->editDocument(static fn(DOMDocument $doc) => VirtualIps::replace($doc, VirtualIps::draft($doc)['revision'],
		[...VirtualIps::entries($doc), ['id' => str_repeat('a', 32), 'role' => 'lan', 'address' => '192.0.2.50']]));
	$payload = SyncPayload::build($store->document(), ['synchronizevirtualip'], false);
	$sent = $payload->sections['synchronizevirtualip'][0];
	carpCheck(str_contains($sent, '<advskew>110</advskew>') && str_contains($sent, '192.0.2.10') && !str_contains($sent, '192.0.2.50'), $sent);
	$peer = ConfigurationDocument::parse('<freesense format="2.0"><virtualip><vip><mode>ipalias</mode><interface>lan</interface><subnet>192.0.2.60</subnet></vip>'
		. '<vip><mode>carp</mode><interface>lan</interface><subnet>192.0.2.99</subnet></vip></virtualip></freesense>');
	$payload->apply($peer);
	$received = $peer->saveXML();
	carpCheck(str_contains($received, '192.0.2.60') && str_contains($received, '192.0.2.1<') && !str_contains($received, '192.0.2.99'), $received);

	// 1.2 import: identifiers and passwords stay, an alias may come before its CARP parent, and a broken entry is reported.
	$legacy = '<?xml version="1.0"?><freesense><version>24.0</version><system/><interfaces><wan><if>em1</if><enable/><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet></wan>'
		. '<lan><if>em0</if><enable/><ipaddr>192.0.2.2</ipaddr><subnet>24</subnet></lan></interfaces><virtualip>'
		. '<vip><mode>ipalias</mode><interface>_vip5f0000000000a</interface><uniqid>5f0000000000b</uniqid><subnet>192.0.2.10</subnet><subnet_bits>24</subnet_bits></vip>'
		. '<vip><mode>carp</mode><interface>lan</interface><vhid>3</vhid><advskew>0</advskew><advbase>1</advbase><password>fixture</password>'
		. '<uniqid>5f0000000000a</uniqid><subnet_bits>24</subnet_bits><subnet>192.0.2.1</subnet><descr><![CDATA[Gateway]]></descr></vip>'
		. '<vip><mode>proxyarp</mode><interface>wan</interface><type>single</type><subnet_bits>32</subnet_bits><subnet>198.51.100.40</subnet></vip>'
		. '<vip><mode>carp</mode><interface>opt9</interface><subnet>203.0.113.1</subnet></vip></virtualip>'
		. '<virtualip_carp_maintenancemode></virtualip_carp_maintenancemode></freesense>';
	$result = ConfigurationImporter12::analyse($legacy);
	carpCheck(str_contains($result['xml'], '<interface>_vip5f0000000000a</interface>') && str_contains($result['xml'], '<uniqid>5f0000000000a</uniqid>')
		&& str_contains($result['xml'], '198.51.100.40') && str_contains($result['xml'], 'virtualip_carp_maintenancemode')
		&& !str_contains($result['xml'], '203.0.113.1'), $result['xml']);
	carpCheck(str_contains(implode("\n", $result['report']['unsupported']), 'Virtual IP "203.0.113.1" is not configured')
		&& !str_contains(implode("\n", [...$result['report']['unsupported'], ...$result['report']['notes']]), 'fixture'), json_encode($result['report']));
	// `_vip<uniqid>` references (REST API listeners and others) name the imported identifier unchanged.
	$choices = VirtualIps::choices(ConfigurationDocument::parse($result['xml']));
	carpCheck(isset($choices['5f0000000000a'], $choices['5f0000000000b']), 'Imported identifiers changed: ' . json_encode(array_keys($choices)));
	echo "CARP virtual IP tests passed.\n";
} finally {
	foreach (glob($dir . '/*') as $file) is_dir($file) ? null : unlink($file);
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
	}
	rmdir($dir);
}
