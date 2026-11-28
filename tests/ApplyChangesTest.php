<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* The WebUI Apply Changes: pending state, applying the reviewed candidate, stale reviews and grants. */

use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Activation\ApplyChanges;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Http\ApplyChangesForm;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function applyCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$dir = sys_get_temp_dir() . '/freesense-apply-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces></freesense>');
	$policy = new StoredPolicy($store);
	$policy->replace($policy->read()['revision'], [['enabled' => true, 'action' => 'pass', 'source' => 'any', 'destination' => 'any']]);
	$kernel = new TestPacketFilter();
	$followed = 0;
	$changes = new ApplyChanges($store, new PolicyActivation($store, new ActivationJournal($dir), $kernel), afterApply: static function () use (&$followed): void {
		$followed++;
	});
	$pending = $changes->status();
	applyCheck($pending['changed'] && is_string($pending['sha']) && $pending['error'] === null, 'A new configuration is pending: ' . json_encode($pending));
	$allow = static fn(DOMDocument $doc) => null;
	$result = $changes->apply($pending['sha'], $allow);
	applyCheck($kernel->native['enabled'] && !$result['changed'] && $result['message'] === 'The changes have been applied successfully.'
		&& $followed === 1, 'Apply: ' . json_encode($result));
	$policy->replace($policy->read()['revision'], [['enabled' => true, 'action' => 'block', 'source' => '192.0.2.9', 'destination' => 'any'],
		['enabled' => true, 'action' => 'pass', 'source' => 'any', 'destination' => 'any']]);
	applyCheck($changes->status()['changed'], 'A saved rule is pending.');
	$loads = $kernel->loads;
	try {
		$changes->apply($pending['sha'], $allow);
		throw new LogicException('Applied a stale review.');
	} catch (DomainException) {}
	try {
		$changes->apply($changes->status()['sha'], static function (DOMDocument $doc): never {
			throw new DomainException('Access changed.');
		});
		throw new LogicException('Applied without the grant.');
	} catch (DomainException) {}
	applyCheck($kernel->loads === $loads, 'A refused apply loaded rules.');
	// The page grants of 1.2: each page's Apply button uses that page's write permission.
	applyCheck(ApplyChangesForm::Rules->permission() === ApiPermission::EditRules && ApplyChangesForm::Nat->permission() === ApiPermission::EditNat
		&& ApplyChangesForm::Aliases->permission() === ApiPermission::EditAliases && ApplyChangesForm::Interfaces->permission() === ApiPermission::EditWanSettings, 'Apply grants.');
	echo "Apply Changes passed: pending state, reviewed candidate, stale and unauthorized refusals.\n";
} finally {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $entry) {
		if (is_file($entry)) unlink($entry);
	}
	@rmdir($dir);
}
