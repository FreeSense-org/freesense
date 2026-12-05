<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Config\ChangeAttribution;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Console\ApplianceConsole;
use FreeSense\Network\Diagnostics\SnapshotCollector;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function verifyConsole(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}

$dir = sys_get_temp_dir() . '/freesense-console-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><wan><if>igc1</if><device>em1</device></wan>'
		. '<lan><descr>Local</descr><device>pppoe1</device></lan></interfaces>'
		. '<system><hostname>lab</hostname></system></freesense>');
	$collector = IfconfigFixture::collector(static fn(array $args): string => "em0: flags=1<UP> mtu 1500\nem1: flags=1<UP> mtu 1500\n");
	$stops = 0;
	$console = new ApplianceConsole($store, $collector, 'UEFI', static function () use (&$stops): void { ++$stops; });
	$original = $store->read();
	verifyConsole(str_contains($console->handle('status'), 'Present interfaces em0 em1'), 'shows actual available devices');
	foreach (['lan bad*', 'lan nonexistent', 'unexpected command', 'POWER OFF'] as $bad) {
		$console->handle($bad);
	}
	try {
		$console->handle('lan em1');
		throw new LogicException('Expected duplicate assignment refusal');
	} catch (RuntimeException $e) {
		verifyConsole(str_contains($e->getMessage(), 'another assignment'), 'reject a device owned by another assignment');
	}
	verifyConsole($store->read() === $original && $stops === 0, 'refusals preserve all state');
	verifyConsole($console->handle('lan em0') === 'Saved LAN assignment: em0 (configuration only).', 'successful assignment');
	// The assignment is its own action in the history: the console login and what was done.
	$note = json_decode((string)file_get_contents($dir . '/config-revision.json'), true);
	verifyConsole(is_array($note) && preg_match('/\A[A-Za-z0-9._-]+@console\z/', (string)$note['user']) === 1 && $note['description'] === 'Assign the LAN interface em0'
		&& ChangeAttribution::current() === null, 'the LAN assignment is attributed to the console and the attribution ends');
	$doc = $store->document();
	$x = new DOMXPath($doc);
	verifyConsole($x->evaluate('string(/freesense/interfaces/lan/if)') === 'em0'
		&& !$x->evaluate('boolean(/freesense/interfaces/lan/device)')
		&& $x->evaluate('boolean(/freesense/interfaces/lan/enable)')
		&& $x->evaluate('string(/freesense/interfaces/lan/descr)') === 'Local'
		&& $x->evaluate('string(/freesense/system/hostname)') === 'lab', 'preserve unrelated values');
	$status = $console->handle('status');
	verifyConsole(str_contains($status, 'Assignment lan "em0"') && str_contains($status, hash('sha256', $store->read()))
		&& str_contains($status, 'Firmware UEFI') && str_contains($status, 'PHP ' . PHP_VERSION), 'operator status after save');
	$console->handle('poweroff');
	$console->handle('no');
	verifyConsole($stops === 0, 'cancel shutdown');
	$console->handle('poweroff');
	$console->handle('POWER OFF');
	verifyConsole($stops === 1, 'confirmed shutdown');
} finally {
	foreach (['config.xml', 'config.lock', 'config-history.json', 'config-revision.json'] as $file) {
		if (file_exists($dir . '/' . $file)) {
			unlink($dir . '/' . $file);
		}
	}
	rmdir($dir);
}
echo "Physical console assignment, status, refusal and shutdown checks passed.\n";
