<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Boot never leaves PF off or empty: restore, rebuild from the configuration, else the fail-closed fallback. */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\BootGuard;
use FreeSense\Firewall\Activation\FallbackFirewall;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Notifications\Notice;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function guardCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$dir = sys_get_temp_dir() . '/freesense-boot-guard-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$config = static fn(string $lan): string => '<freesense format="2.0"><interfaces><lan><enable/><if>' . $lan . '</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><enable/><if>em1</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan></interfaces></freesense>';
	$store->save($config('em0'));
	$kernel = new TestPacketFilter();
	$loaded = [];
	$fallback = new FallbackFirewall($dir, static function (string $rules) use ($kernel, &$loaded): void {
		$loaded[] = $rules;
		$kernel->native = $kernel->nativeForText($rules);
	}, static function () use ($kernel): array {
		return $kernel->native;
	});
	$notices = [];
	$service = static fn(): PolicyActivation => new PolicyActivation($store, new ActivationJournal($dir), $kernel, fallback: $fallback);
	$guard = static function () use ($store, $service, $fallback, &$notices): BootGuard {
		return new BootGuard($store, $service(), $fallback, static function (Notice $notice) use (&$notices): void {
			$notices[] = $notice->subject;
		});
	};

	// A fresh draft with nothing confirmed is applied (1.2 loads the configured rules at boot).
	$policy = new StoredPolicy($store);
	$policy->replace($policy->read()['revision'], [['enabled' => true, 'action' => 'pass', 'source' => '192.0.2.50', 'destination' => 'any']]);
	guardCheck($guard()->ensure()['state'] === 'rebuilt' && $kernel->native['enabled'], 'The saved rules were not loaded.');
	guardCheck($guard()->ensure()['state'] === 'active', 'A loaded confirmed policy is kept.');
	$kernel->reset();
	guardCheck($guard()->ensure()['state'] === 'restored' && $kernel->native['enabled'], 'A cold filter takes the confirmed policy.');

	// Applying the confirmed rules again onto a cold filter loads them (never a no-op while PF is off).
	$kernel->reset();
	$again = $service();
	$again->apply($again->status()['configured_sha256']);
	guardCheck($kernel->native['enabled'], 'The unchanged candidate was not loaded onto a cold filter.');

	// Interfaces reassigned: the old generation cannot return; the rules are rebuilt from the configuration, with a notice.
	$kernel->reset();
	$store->save(str_replace('<if>em0</if>', '<if>em2</if>', $store->read()));
	$notices = [];
	$result = $guard()->ensure();
	guardCheck($result['state'] === 'rebuilt' && $kernel->native['enabled'] && $service()->status()['active_sha256'] !== null
		&& $notices === ['Firewall rules rebuilt at boot'], 'Reassigned interfaces: ' . json_encode([$result, $notices]));

	// Nothing compiles (LAN gone): fail closed, never off.
	$kernel->reset();
	$store->save('<freesense format="2.0"><interfaces><wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr></wan></interfaces></freesense>');
	$notices = [];
	$result = $guard()->ensure();
	guardCheck($result['state'] === 'fallback' && $kernel->native['enabled'] && !$kernel->native['empty']
		&& end($loaded) === "block drop log all\npass quick on lo0 all\n" && $notices === ['Firewall fail-closed fallback active']
		&& $fallback->matches($kernel->native), 'Fallback: ' . json_encode($result));

	// With a LAN the fallback passes management from it.
	$doc = new DOMDocument();
	$doc->loadXML($config('em0'));
	$text = FallbackFirewall::rules($doc);
	guardCheck(str_contains($text, 'pass in quick on em0 inet proto tcp from 192.0.2.0/24 to 192.0.2.1 port = 443 keep state label "fs:fallback"')
		&& str_contains($text, 'port = 22 keep state') && str_starts_with($text, "block drop log all\n"), 'Fallback management rules: ' . $text);

	// The operator repairs the configuration and applies over the fallback; the record is forgotten.
	$store->save($config('em0'));
	$engine = $service();
	$digest = $engine->status()['configured_sha256'];
	$engine->apply($digest);
	guardCheck($engine->status()['active_sha256'] === $digest && !$fallback->recorded(), 'The fallback could not be replaced.');
	// After an import the policy confirmed before it never comes back: if the imported one cannot be loaded, fail closed.
	$policy = new StoredPolicy($store);
	$policy->replace($policy->read()['revision'], [['enabled' => true, 'action' => 'pass', 'source' => 'any', 'destination' => 'any']]);
	$engine = $service();
	$engine->apply($engine->status()['configured_sha256']);
	$old = $kernel->native;
	\FreeSense\Config\Import\ImportedConfiguration::requestRebuild($dir);
	$store->save(str_replace('<if>em0</if>', '<if>em7</if>', $store->read()) . '');
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
		. '<firewall><rule id="' . str_repeat('c', 32) . '" enabled="true" action="pass" source="@gone" destination="any"/></firewall></freesense>');
	$kernel->reset();
	try {
		$service()->recover();
		throw new LogicException('The policy from before the import was restored.');
	} catch (DomainException) {
	}
	guardCheck(!$kernel->native['enabled'], 'Nothing was loaded by the refused recovery.');
	$result = $guard()->ensure();
	guardCheck($result['state'] === 'fallback' && $kernel->native !== $old && str_starts_with((string)end($loaded), "block drop log all\n")
		&& str_contains((string)end($loaded), 'pass out quick from (self) to any keep state'), 'A failed import keeps the old policy: ' . json_encode($result));
	guardCheck(\FreeSense\Config\Import\ImportedConfiguration::rebuildRequested($dir), 'The next start tries the imported rules again.');
	echo "Boot guard passed: restore, rebuild after reassignment, fail-closed fallback and repair.\n";
} finally {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (is_file($entry)) unlink($entry);
	}
	@rmdir($dir);
}
