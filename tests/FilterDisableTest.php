<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* "Disable all packet filtering": the confirmed state is PF off, it survives a restart, and filtering can come back. */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\BootGuard;
use FreeSense\Firewall\Activation\FallbackFirewall;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\DefaultPolicy;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function check(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}

function xml(string $system): string {
	return '<freesense format="2.0"><system><hostname>fs</hostname>' . $system . '</system><interfaces>'
		. '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><enable/><if>em1</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan></interfaces></freesense>';
}

$dir = sys_get_temp_dir() . '/freesense-filter-disable-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save(xml(''));
	$kernel = new TestPacketFilter();
	$service = static fn(): PolicyActivation => new PolicyActivation($store, new ActivationJournal($dir), $kernel);
	check((new DefaultPolicy($store, $service()))->ensure()['state'] === 'confirmed' && $kernel->native['enabled'], 'Baseline.');
	$enabled = $store->read();

	$store->save(str_replace('</hostname>', '</hostname><disablefilter>enabled</disablefilter>', $enabled));
	$digest = $service()->apply($service()->status()['configured_sha256']);
	check(!$kernel->native['enabled'] && $service()->status()['active_sha256'] === $digest, 'Disabling did not turn PF off.');
	check($service()->apply($digest) === $digest && !$kernel->native['enabled'], 'A repeated apply changed the disabled state.');
	// A restart (cold filter) restores the confirmed generation without enabling PF, and the boot guard accepts it.
	$kernel->reset();
	$guard = new BootGuard($store, $service(), new FallbackFirewall($dir, static function (): void {
		throw new RuntimeException('The fallback must not load.');
	}), static function (): void {});
	$boot = $guard->ensure();
	check($boot['state'] === 'restored' && !$kernel->native['enabled'] && $service()->status()['active_sha256'] === $digest, json_encode($boot));

	// An interrupted disable (rules loaded, PF still on) is finished by recovery.
	$store->save($enabled);
	$service()->apply($service()->status()['configured_sha256']);
	check($kernel->native['enabled'], 'Enabling again did not turn PF on.');
	$store->save(str_replace('</hostname>', '</hostname><disablefilter>enabled</disablefilter>', $enabled));
	$kernel->fault = 'after';
	try {
		$service()->apply($service()->status()['configured_sha256']);
		throw new RuntimeException('The simulated interruption did not happen.');
	} catch (Error) {
	}
	$kernel->fault = '';
	$kernel->native['enabled'] = true;
	$service()->recover();
	check(!$kernel->native['enabled'] && $service()->status()['pending_sha256'] === null, 'Recovery did not finish the disable.');

	// Leaving the disabled state loads and enables the saved policy.
	$store->save($enabled);
	$digest = $service()->apply($service()->status()['configured_sha256']);
	check($kernel->native['enabled'] && !$kernel->native['empty'] && $service()->status()['active_sha256'] === $digest, 'Filtering did not return.');

	echo "Disable all packet filtering: PF off, restart, interruption and re-enable checks passed.\n";
} finally {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (is_file($entry)) {
			unlink($entry);
		}
	}
	@rmdir($dir);
}
