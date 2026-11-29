<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* LAGG: validation, rendered commands, VLAN on a LAGG, removal safety, assignment ports and the 1.2 import. */
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Interfaces\LaggForm;
use FreeSense\Http\Interfaces\VlanForm;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Interfaces\InterfaceAssignments;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function checkLagg(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}
function refuseLagg(callable $operation, string $field, string $text): void {
	try {
		$operation();
	} catch (FormError $error) {
		checkLagg(isset($error->fields[$field]) && str_contains($error->fields[$field], $text), "Wrong refusal $field: " . $error->getMessage() . json_encode($error->fields));
		return;
	}
	throw new RuntimeException("Expected a refusal of $field.");
}

$dir = realpath(sys_get_temp_dir()) . '/freesense-lagg-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><wan><if>em0</if><enable/><ipaddr>dhcp</ipaddr></wan>'
		. '<lan><if>em1</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
	$collector = IfconfigFixture::collector(implode("\n", array_map(static fn(string $name): string
		=> "$name: flags=8843<UP,BROADCAST,RUNNING> metric 0 mtu 1500\n\tether 52:54:00:00:00:0" . substr($name, -1), ['em0', 'em1', 'em2', 'em3'])));
	$observed = $collector->collect()->devices;
	$allow = static function (): void {};
	$revision = static fn(): string => DeviceCatalog::revision($store->document());
	$values = ['members' => ['em2', 'em3'], 'proto' => 'lacp', 'failovermaster' => 'auto', 'lacptimeout' => 'fast', 'lagghash' => 'l2,l3', 'descr' => 'Uplink'];
	$create = static fn(array $over) => LaggForm::Create->execute($store, ['revision' => $revision()] + $over + $values, $allow, $collector);
	refuseLagg(fn() => $create(['members' => ['em1', 'em2']]), 'members', 'em1) is invalid');
	refuseLagg(fn() => $create(['members' => []]), 'members', 'required');
	refuseLagg(fn() => $create(['proto' => 'fec']), 'proto', 'invalid');
	refuseLagg(fn() => $create(['proto' => 'failover', 'failovermaster' => 'em0']), 'failovermaster', 'selected as member');
	$create([]);
	checkLagg(str_contains($store->read(), '<laggs><lagg><members>em2,em3</members><descr>Uplink</descr><laggif>lagg0</laggif><proto>lacp</proto>'
		. '<lacptimeout>fast</lacptimeout><lagghash>l2,l3</lagghash></lagg></laggs>'), $store->read());
	refuseLagg(fn() => $create(['members' => ['em2']]), 'members', 'invalid');

	$unit = DeviceCatalog::units($store->document(), $observed)['lagg0'];
	$lines = array_map(static fn(array $argv): string => implode(' ', array_slice($argv, 1)), $unit->commands);
	checkLagg($lines === ['lagg0 create', 'em2 up', 'lagg0 laggport em2', 'em3 up', 'lagg0 laggport em3', 'lagg0 laggproto lacp lacp_fast_timeout lagghash l2,l3', 'lagg0 up'],
		implode('; ', $lines));

	// Failover puts the master first.
	LaggForm::Edit->execute($store, ['revision' => $revision(), 'id' => '0', 'proto' => 'failover', 'failovermaster' => 'em3'] + $values, $allow, $collector);
	$lines = array_map(static fn(array $argv): string => implode(' ', array_slice($argv, 1)), DeviceCatalog::units($store->document(), $observed)['lagg0']->commands);
	checkLagg($lines[1] === 'em3 up' && in_array('lagg0 laggproto failover', $lines, true), implode('; ', $lines));

	// A VLAN on the LAGG waits for it and keeps it in use; members are not offered for assignment.
	VlanForm::Create->execute($store, ['revision' => $revision(), 'if' => 'lagg0', 'tag_type' => 'ctag', 'tag' => '30', 'pcp' => '', 'descr' => ''], $allow, $collector);
	checkLagg(DeviceCatalog::units($store->document(), $observed)['lagg0.30']->needs === ['lagg0'], 'The VLAN does not wait for its LAGG.');
	refuseLagg(fn() => LaggForm::Remove->execute($store, ['revision' => $revision(), 'id' => '0'], $allow, $collector), 'id', 'VLAN 30 on lagg0');
	$view = (new InterfaceAssignments())->view($store->document(), $observed, false);
	checkLagg($view['availableDevices'] === ['lagg0', 'lagg0.30'], 'Assignable ports: ' . json_encode($view['availableDevices']));

	$legacy = '<?xml version="1.0"?><freesense><version>24.0</version><system/><interfaces><wan><if>em0</if><enable/><ipaddr>dhcp</ipaddr></wan>'
		. '<lan><if>lagg0.20</if><enable/><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
		. '<laggs><lagg><members>em1,em2</members><descr></descr><laggif>lagg0</laggif><proto>lacp</proto></lagg></laggs>'
		. '<vlans><vlan><if>lagg0</if><tag>20</tag><vlanif>lagg0.20</vlanif></vlan></vlans></freesense>';
	$result = ConfigurationImporter12::analyse($legacy);
	checkLagg(str_contains($result['xml'], '<laggif>lagg0</laggif>') && str_contains($result['xml'], '<vlanif>lagg0.20</vlanif>'), $result['xml']);
	checkLagg(!str_contains(implode("\n", $result['report']['unsupported']), 'LAGG') && !str_contains(implode("\n", $result['report']['unsupported']), 'lagg'),
		implode("\n", $result['report']['unsupported']));
	echo "LAGG tests passed.\n";
} finally {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
		$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
	}
	rmdir($dir);
}
