<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Bridges: pinned validation and STP options, rendered commands, assignment and removal safety, and the 1.2 import. */
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\Interfaces\BridgeForm;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Interfaces\InterfaceAssignments;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function checkBridge(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}
function refuseBridge(callable $operation, string $field, string $text): void {
	try {
		$operation();
	} catch (FormError $error) {
		checkBridge(isset($error->fields[$field]) && str_contains($error->fields[$field], $text), "Wrong refusal $field: " . $error->getMessage() . json_encode($error->fields));
		return;
	}
	throw new RuntimeException("Expected a refusal of $field.");
}

$dir = realpath(sys_get_temp_dir()) . '/freesense-bridge-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><wan><if>em0</if><enable/><ipaddr>dhcp</ipaddr></wan>'
		. '<lan><if>em1</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan><opt1><if>em2</if><enable/><descr>Cameras</descr></opt1>'
		. '<opt2><if>em3</if><enable/></opt2></interfaces></freesense>');
	$collector = IfconfigFixture::collector("em0: flags=8843<UP> metric 0 mtu 1500\nem1: flags=8843<UP> metric 0 mtu 9000\n\tether 52:54:00:00:00:01\n"
		. "em2: flags=8843<UP> metric 0 mtu 1500\n\tether 52:54:00:00:00:02\nem3: flags=8843<UP> metric 0 mtu 1500\n\tether 52:54:00:00:00:03\n");
	$observed = $collector->collect()->devices;
	$allow = static function (): void {};
	$revision = static fn(): string => DeviceCatalog::revision($store->document());
	$values = ['members' => ['lan', 'opt1'], 'descr' => 'Flat', 'maxaddr' => '', 'timeout' => '600', 'span' => ['opt2'], 'edge' => ['opt1'], 'autoedge' => [],
		'ptp' => [], 'autoptp' => [], 'static' => [], 'private' => ['opt1'], 'ip6linklocal' => false, 'enablestp' => true, 'proto' => 'rstp', 'stp' => ['lan', 'opt1'],
		'maxage' => '20', 'fwdelay' => '15', 'hellotime' => '', 'priority' => '4096', 'holdcnt' => '', 'ports' => [['role' => 'opt1', 'priority' => '64', 'pathcost' => '200']]];
	$schema = BridgeForm::Create->schema($store->document());
	// The command descriptor accepts the page's values.
	FormInput::read(['CONTENT_TYPE' => 'application/json'], $schema, json_encode(['revision' => $revision()] + $values, JSON_THROW_ON_ERROR));
	$create = static fn(array $over) => BridgeForm::Create->execute($store, ['revision' => $revision()] + $over + $values, $allow, $collector);
	refuseBridge(fn() => $create(['members' => []]), 'members', 'At least one');
	refuseBridge(fn() => $create(['members' => ['opt9']]), 'members', 'cannot be a member');
	refuseBridge(fn() => $create(['maxage' => '41']), 'maxage', 'between 6 and 40');
	refuseBridge(fn() => $create(['span' => ['lan']]), 'span', 'cannot be part');
	refuseBridge(fn() => $create(['edge' => ['opt2']]), 'edge', 'not part of the bridge');
	refuseBridge(fn() => $create(['ports' => [['role' => 'opt1', 'priority' => '241']]]), 'ports', 'between 0 and 240');
	$create([]);
	checkBridge(str_contains($store->read(), '<bridges><bridged><members>lan,opt1</members><enablestp></enablestp><descr>Flat</descr>')
		&& str_contains($store->read(), '<ifpriority>opt1:64</ifpriority><ifpathcost>opt1:200</ifpathcost><span>opt2</span><edge>opt1</edge><private>opt1</private><stp>lan,opt1</stp><bridgeif>bridge0</bridgeif>'),
		$store->read());
	refuseBridge(fn() => $create(['members' => ['opt1'], 'span' => [], 'edge' => [], 'private' => [], 'stp' => [], 'ports' => []]), 'members', 'part of another bridge');

	$unit = DeviceCatalog::units($store->document(), $observed)['bridge0'];
	$render = static fn(array $list): array => array_map(static fn(array $argv): string => basename($argv[0]) . ' ' . implode(' ', array_slice($argv, 1)), $list);
	checkBridge($render($unit->commands) === ['ifconfig bridge0 create', 'ifconfig em1 mtu 1500', 'ifconfig em1 up', 'ifconfig bridge0 addm em1',
		'ifconfig em2 up', 'ifconfig bridge0 addm em2', 'ifconfig bridge0 up'], implode('; ', $render($unit->commands)));
	foreach (['ifconfig bridge0 proto rstp', 'ifconfig bridge0 stp em2', 'ifconfig bridge0 maxage 20', 'ifconfig bridge0 fwddelay 15', 'ifconfig bridge0 priority 4096',
		'ifconfig bridge0 ifpriority em2 64', 'ifconfig bridge0 ifpathcost em2 200', 'ifconfig bridge0 timeout 600', 'ifconfig bridge0 span em3',
		'ifconfig bridge0 edge em2', 'ifconfig bridge0 private em2', 'ndp -i bridge0 -- -auto_linklocal', 'ndp -i em1 -- auto_linklocal'] as $line) {
		checkBridge(in_array($line, $render($unit->extra), true), "Missing $line in " . implode('; ', $render($unit->extra)));
	}

	// The bridge is assignable; while assigned it stays, and a member interface cannot be deleted.
	$assignments = new InterfaceAssignments();
	$store->editDocument(static fn(DOMDocument $doc) => $assignments->add($doc, 'bridge0', $observed, false));
	refuseBridge(fn() => BridgeForm::Remove->execute($store, ['revision' => $revision(), 'id' => '0'], $allow, $collector), 'id', 'interface OPT3');
	checkBridge(in_array('Bridges', array_column($assignments->usageOf($store->document(), 'opt1'), 'area'), true), 'A member interface is in use.');

	$legacy = '<?xml version="1.0"?><freesense><version>24.0</version><system/><interfaces><wan><if>em0</if><enable/><ipaddr>dhcp</ipaddr></wan>'
		. '<lan><if>bridge0</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan><opt1><if>em1</if><enable/></opt1><opt2><if>em2</if><enable/></opt2></interfaces>'
		. '<bridges><bridged><members>opt1,opt2</members><enablestp></enablestp><descr><![CDATA[LAN]]></descr><maxaddr></maxaddr><proto>stp</proto>'
		. '<ifpriority>opt1:32</ifpriority><ifpathcost></ifpathcost><stp>opt1</stp><bridgeif>bridge0</bridgeif></bridged></bridges></freesense>';
	$result = ConfigurationImporter12::analyse($legacy);
	checkBridge(str_contains($result['xml'], '<members>opt1,opt2</members>') && str_contains($result['xml'], '<ifpriority>opt1:32</ifpriority>')
		&& str_contains($result['xml'], '<proto>stp</proto>'), $result['xml']);
	$unsupported = implode("\n", $result['report']['unsupported']);
	checkBridge(!str_contains($unsupported, 'bridge'), $unsupported);
	echo "Bridge tests passed.\n";
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
	}
	rmdir($dir);
}
