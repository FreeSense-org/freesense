<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* VLAN and QinQ: validation, rendered commands, native reconciliation, removal safety, assignment and the 1.2 import. */
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Interfaces\QinqForm;
use FreeSense\Http\Interfaces\VlanForm;
use FreeSense\Http\Interfaces\VlanPage;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Devices\DeviceService;
use FreeSense\Network\Interfaces\InterfaceAssignments;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function checkDevice(bool $condition, string $message): void {
	if (!$condition) {
		throw new RuntimeException($message);
	}
}

function refuseDevice(callable $operation, string $field, string $text = ''): void {
	try {
		$operation();
	} catch (FormError $error) {
		checkDevice(isset($error->fields[$field]) && ($text === '' || str_contains($error->fields[$field], $text)),
			"Wrong refusal for $field: " . $error->getMessage() . ' ' . json_encode($error->fields));
		return;
	}
	throw new RuntimeException("Expected a refusal of $field.");
}

/** A kernel that creates and destroys what ifconfig is told to. */
final class DeviceKernel {
	/** @var array<string,true> */
	public array $devices = ['em0' => true, 'em1' => true, 'em2' => true];
	/** @var list<string> */
	public array $ran = [];

	public function run(array $argv): CommandOutput {
		$line = implode(' ', array_slice($argv, 1));
		$this->ran[] = $line;
		if (preg_match('/\A(\S+) destroy\z/', $line, $match) === 1) {
			$found = isset($this->devices[$match[1]]);
			unset($this->devices[$match[1]]);
			return new CommandOutput($found ? 0 : 1, '');
		}
		if (preg_match('/ create .*\bname (\S+)\z/', $line, $match) === 1) {
			$this->devices[$match[1]] = true;
		}
		return new CommandOutput(0, '');
	}

	public function text(): string {
		$lines = [];
		foreach (array_keys($this->devices) as $index => $name) {
			$lines[] = "$name: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500";
			$lines[] = "\tether 52:54:00:00:00:0" . ($index % 10);
		}
		return implode("\n", $lines);
	}
}

$dir = realpath(sys_get_temp_dir()) . '/freesense-devices-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><system><hostname>keep</hostname></system><interfaces><wan><if>em0</if><enable/><ipaddr>dhcp</ipaddr></wan>'
		. '<lan><if>em1</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
	$kernel = new DeviceKernel();
	$collector = IfconfigFixture::collector(static fn(): string => $kernel->text());
	$allow = static function (): void {};
	$revision = static fn(): string => DeviceCatalog::revision($store->document());
	$vlan = static fn(array $values, VlanForm $form = VlanForm::Create): array => $form->execute($store,
		['revision' => $revision()] + $values + ['tag_type' => 'ctag', 'pcp' => '', 'descr' => ''], $allow, $collector);

	// Validation, with the pinned messages.
	refuseDevice(fn() => $vlan(['if' => 'em9', 'tag' => '10']), 'if', 'parent is invalid');
	refuseDevice(fn() => $vlan(['if' => 'em2', 'tag' => '4095']), 'tag', 'between 1 and 4094');
	refuseDevice(fn() => $vlan(['if' => 'em2', 'tag' => '10', 'pcp' => '8']), 'pcp', 'between 0 and 7');
	$vlan(['if' => 'em2', 'tag' => '10', 'pcp' => '5', 'descr' => 'Guests']);
	refuseDevice(fn() => $vlan(['if' => 'em2', 'tag' => '10']), 'tag', 'already defined');
	$xml = $store->read();
	checkDevice(str_contains($xml, '<vlans><vlan><if>em2</if><tag_type>ctag</tag_type><tag>10</tag><pcp>5</pcp><descr>Guests</descr><vlanif>em2.10</vlanif></vlan></vlans>')
		&& str_contains($xml, '<system><hostname>keep</hostname></system>'), 'The 1.2 element shape: ' . $xml);
	checkDevice(InterfaceBinding::validDevice('em2.10') && InterfaceBinding::validDevice('em2.100.200') && !InterfaceBinding::validDevice('em2.x'),
		'Tagged device names.');

	$qinq = ['if' => 'em2', 'tag_type' => 'stag', 'tag' => '100', 'autogroup' => true, 'descr' => '', 'members' => ['200', '300-301']];
	refuseDevice(fn() => QinqForm::Create->execute($store, ['revision' => $revision()] + ['tag' => '10'] + $qinq, $allow, $collector), 'tag', 'normal VLAN');
	refuseDevice(fn() => QinqForm::Create->execute($store, ['revision' => $revision()] + ['members' => ['5000']] + $qinq, $allow, $collector), 'members');
	QinqForm::Create->execute($store, ['revision' => $revision()] + $qinq, $allow, $collector);
	checkDevice(str_contains($store->read(), '<qinqentry><if>em2</if><tag_type>stag</tag_type><tag>100</tag><autogroup></autogroup><members>200 300 301</members>'),
		'QinQ element shape: ' . $store->read());

	// Rendered commands and reconciliation: parents first, nothing rebuilt twice, removed entries destroyed.
	$service = new DeviceService($collector, $kernel->run(...), new PrivateServiceState("$dir/run"));
	$first = $service->apply($store->document());
	checkDevice($first['pending'] === [] && $first['changed'] === ['em2.10', 'em2.100', 'em2.100.200', 'em2.100.300', 'em2.100.301'], json_encode($first));
	checkDevice(in_array('vlan create vlan 10 vlandev em2 vlanproto 802.1q vlanpcp 5 name em2.10', $kernel->ran, true)
		&& in_array('vlan create vlan 100 vlandev em2 vlanproto 802.1ad name em2.100', $kernel->ran, true)
		&& in_array('vlan create vlan 200 vlandev em2.100 name em2.100.200', $kernel->ran, true)
		&& in_array('em2.100.200 group QinQ', $kernel->ran, true), implode("\n", $kernel->ran));
	$kernel->ran = [];
	checkDevice($service->apply($store->document())['changed'] === [] && $kernel->ran === [], 'An unchanged device was touched.');

	// Assignable, and removal is refused while assigned.
	$assignments = new InterfaceAssignments();
	$assignments->view($store->document(), $collector->collect()->devices, false);
	$store->editDocument(static fn(DOMDocument $doc) => $assignments->add($doc, 'em2.10', $collector->collect()->devices, false));
	checkDevice(InterfaceBinding::forRole($store->document(), 'opt1')->device === 'em2.10', 'The VLAN was not assigned.');
	refuseDevice(fn() => VlanForm::Remove->execute($store, ['revision' => $revision(), 'id' => '0'], $allow, $collector), 'id', 'interface OPT1');
	refuseDevice(fn() => $vlan(['id' => '0', 'if' => 'em2', 'tag' => '11'], VlanForm::Edit), 'tag', 'cannot be changed while the interface is assigned');
	$vlan(['id' => '0', 'if' => 'em1', 'tag' => '10'], VlanForm::Edit);
	checkDevice(InterfaceBinding::forRole($store->document(), 'opt1')->device === 'em1.10', 'A changed parent must carry the assignment.');
	$moved = $service->apply($store->document());
	checkDevice($moved['removed'] === ['em2.10'] && $moved['changed'] === ['em1.10'], json_encode($moved));

	QinqForm::Remove->execute($store, ['revision' => $revision(), 'id' => '0'], $allow, $collector);
	$removed = $service->apply($store->document());
	checkDevice($removed['removed'] === ['em2.100.301', 'em2.100.300', 'em2.100.200', 'em2.100'], json_encode($removed));

	$page = (new VlanPage($collector))->read($store, $store->document(), VlanForm::PATH)->packet()['body']['data'];
	checkDevice($page['rows'][0]['uses'] === ['interface OPT1'] && $page['rows'][0]['name'] === 'em1.10', json_encode($page));

	// A VLAN is a PPPoE port, and a PPP link keeps it in use.
	checkDevice(in_array('em1.10', \FreeSense\Http\Interfaces\PppForm::ports($store->document())['network'], true), 'The VLAN is not offered to PPP.');

	// A missing parent waits.
	$kernel->devices = ['em0' => true];
	checkDevice(isset($service->apply($store->document())['pending']['em1.10']), 'A missing parent must leave the VLAN pending.');

	// 1.2 import: devices come first, so the assignments on them are accepted; a broken entry is reported.
	$legacy = '<?xml version="1.0"?><freesense><version>24.0</version><system><hostname>old</hostname></system>'
		. '<interfaces><wan><if>em0</if><enable/><ipaddr>dhcp</ipaddr></wan><lan><if>em1.20</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. '<opt1><if>em2.100.200</if><enable/><descr>Q</descr></opt1></interfaces>'
		. '<vlans><vlan><if>em1</if><tag>20</tag><pcp></pcp><descr><![CDATA[Office]]></descr><vlanif>em1.20</vlanif></vlan>'
		. '<vlan><if>em1</if><tag>9999</tag><vlanif>em1.9999</vlanif></vlan></vlans>'
		. '<qinqs><qinqentry><if>em2</if><tag>100</tag><members>200 201</members><vlanif>em2.100</vlanif></qinqentry></qinqs></freesense>';
	$result = ConfigurationImporter12::analyse($legacy);
	checkDevice(str_contains($result['xml'], '<vlanif>em1.20</vlanif>') && str_contains($result['xml'], '<members>200 201</members>')
		&& !str_contains($result['xml'], '9999'), $result['xml']);
	$unsupported = implode("\n", $result['report']['unsupported']);
	checkDevice(str_contains($unsupported, 'VLAN em1.9999 is not created') && !str_contains($unsupported, 'does not create')
		&& !str_contains($unsupported, 'cannot be used'), $unsupported);

	echo "Network device tests passed.\n";
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
	}
	rmdir($dir);
}
