<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Interfaces\InterfaceGroupForm;
use FreeSense\Network\Interfaces\InterfaceGroupService;
use FreeSense\Network\Interfaces\NativeGroupMembership;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__.'/FakeSystemFacts.php';
function membershipCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
$work = sys_get_temp_dir() . '/fs-membership-' . bin2hex(random_bytes(8));
mkdir($work, 0700);
mkdir("$work/receipt", 0700);
try {
	$store = new ConfigurationStore($work);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan><opt1><enable/><if>em1</if></opt1></interfaces>'
		. '<interface_groups><group><id>' . str_repeat('1', 32) . '</id><name>Office</name><description/>'
		. '<member>lan</member><member>opt1</member></group></interface_groups></freesense>');
	$boot = 2000;
	$members = [];
	$failed = false;
	$calls = [];
	$run = static function (array $argv, int $limit) use (&$members, &$boot, &$failed, &$calls): CommandOutput {
		$calls[] = $argv;
		[, $device, $operation, $group] = $argv;
		if (!$failed && $device === 'em1' && $operation === 'group') {
			$failed = true;
			return new CommandOutput(1, '');
		}
		$members[$group] = $operation === 'group' ? [...($members[$group] ?? []), $device]
			: array_values(array_diff($members[$group], [$device]));
		return new CommandOutput(0, '');
	};
	$facts = new FakeSystemFacts();
	$facts->resolver = static function (string $name) use (&$boot): ?array { return $name === 'kern.boottime' ? ['sec' => $boot, 'usec' => 30] : null; };
	$facts->interfaceResolver = static function () use (&$members): array {
		return array_map(static fn(string $name): array => ['name' => $name, 'groups' => array_keys(array_filter($members, static fn(array $in): bool => in_array($name, $in, true)))],
			['lo0', 'em0', 'em1', 'em2']);
	};
	$service = new InterfaceGroupService(new PrivateServiceState("$work/receipt"), $run, $facts);
	$doc = $store->document();
	try {
		$service->reconcile($doc);
		throw new LogicException('The interrupted operation was reported as completed.');
	} catch (RuntimeException) {}
	membershipCheck($members['Office'] === ['em0'] && $service->reconcile($doc, false) === ['state'=>'pending', 'changes'=>1],
		'Failed transition lost its durable predecessor or target.');
	$members['Office'][] = 'em2';
	$receipt = $store->editDocument(static function (DOMDocument $input): array {
		$input->getElementsByTagName('description')->item(0)->textContent = 'Committed before native reconciliation';
		return ['id'=>str_repeat('1', 32)];
	}, static function (DOMDocument $input, array $receipt) use ($service, $store): array {
		membershipCheck(str_contains($store->read(), 'Committed before native reconciliation'), 'Native work preceded the durable save.');
		return InterfaceGroupForm::afterCommit($input, $receipt, $service);
	});
	membershipCheck($receipt['membership'] === 'pending' && $members['Office'] === ['em0','em2'],
		'The web partial-failure receipt must preserve the saved draft and foreign member.');
	array_pop($members['Office']);
	membershipCheck($service->reconcile($doc)['changes'] === 1 && $service->reconcile($doc)['changes'] === 0,
		'Retry must complete only missing operations, and subsequent reconciliation must be idempotent.');
	$boot++;
	try {
		$service->reconcile($doc);
		throw new LogicException('New boot adopted pre-existing identical kernel memberships.');
	} catch (DomainException) {}
	$members = [];
	membershipCheck($service->reconcile($doc)['changes'] === 2, 'Cold boot did not reconstruct saved membership.');
	$doc->getElementsByTagName('interface_groups')->item(0)->remove();
	membershipCheck($service->reconcile($doc)['changes'] === 2 && !$members['Office'], 'Group deletion did not remove exactly the owned memberships.');
	$empty = new NativeGroupMembership(['Empty' => []]);
	try {
		$empty->changes(['interfaces'=>['em0'=>true], 'groups'=>['Empty'=>['em0']]], new NativeGroupMembership([]), new NativeGroupMembership([]));
		throw new LogicException('An empty group adopted an independently managed kernel group.');
	} catch (DomainException) {}
	echo "Durable interface group transitions, boot-scoped ownership, partial commits, retries and foreign protection passed.\n";
} finally {
	foreach (glob("$work/receipt/*") as $file) { unlink($file); }
	rmdir("$work/receipt");
	foreach (glob("$work/*") as $file) { unlink($file); }
	rmdir($work);
}
