<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Interfaces\InterfaceGroupForm;
use FreeSense\Network\Interfaces\InterfaceGroupService;
use FreeSense\Network\Interfaces\InterfaceGroups;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';
if (PHP_OS !== 'FreeBSD' || $argc !== 5 || !preg_match('/\Afs_members_[a-z0-9]{8}\z/', gethostname())) {
	throw new RuntimeException('Run from the private interface-group membership VNET fixture.');
}
[, $work, $first, $second, $foreign] = $argv;
foreach ([$first, $second, $foreign] as $device) {
	if (!preg_match('/\Aepair[0-9]+[ab]\z/', $device)) {
		throw new RuntimeException('Expected private VNET test interfaces.');
	}
}
function compareMembers(string $name, array $wanted): void {
	$result = CommandOutput::read(['/sbin/ifconfig', '-g', $name]);
	$actual = preg_split('/\s+/', trim($result->stdout), flags: PREG_SPLIT_NO_EMPTY);
	sort($actual, SORT_STRING);
	sort($wanted, SORT_STRING);
	if ($result->exitCode !== 0 || $actual !== $wanted) {
		throw new RuntimeException("Unexpected members in $name.");
	}
	echo $name, ' = ', implode(' ', $actual), "\n";
}
function externalGroup(string $device, string $action, string $group): void {
	if (CommandOutput::read(['/sbin/ifconfig', $device, $action, $group])->exitCode !== 0) {
		throw new RuntimeException('Private native test membership command failed.');
	}
}
$store = new ConfigurationStore($work);
$store->save("<freesense format=\"2.0\"><interfaces><lan><enable/><if>$first</if></lan><opt1><enable/><if>$second</if></opt1></interfaces></freesense>");
$edit = static function (?string $id, string $name, array $roles) use ($store): string {
	$result = $store->editDocument(static fn(DOMDocument $doc) => InterfaceGroups::save($doc, InterfaceGroups::snapshot($doc)['revision'],
		$id, $name, 'Private native membership fixture', $roles));
	return $result['groups'][0]['id'];
};
$state = new PrivateServiceState($work . '/state');
$service = new InterfaceGroupService($state);
$id = $edit(null, 'LabClients', ['lan','opt1']);
externalGroup($first, 'group', 'LabClients');
try {
	$service->reconcile($store->document());
	throw new LogicException('The service adopted a pre-existing identical subset.');
} catch (DomainException) {}
compareMembers('LabClients', [$first]);
externalGroup($first, '-group', 'LabClients');

$mutations = 0;
$interrupted = new InterfaceGroupService($state, static function (array $argv, int $limit) use (&$mutations): CommandOutput {
	if (($argv[2] ?? '') === 'group' && ++$mutations === 2) {
		throw new RuntimeException('Fixture interruption between two real kernel updates.');
	}
	return CommandOutput::read($argv, $limit);
});
try {
	$interrupted->reconcile($store->document());
	throw new LogicException('Expected an interrupted operation.');
} catch (RuntimeException $error) {
	if (!str_starts_with($error->getMessage(), 'Fixture interruption')) { throw $error; }
}
$ordered = [$first, $second];
sort($ordered, SORT_STRING);
compareMembers('LabClients', [$ordered[0]]);
if ($service->reconcile($store->document(), false) !== ['state'=>'pending', 'changes'=>1]) {
	throw new RuntimeException('Status failed to identify the remaining operation.');
}
externalGroup($foreign, 'group', 'LabClients');
try {
	$service->reconcile($store->document());
	throw new LogicException('The service modified a group with a foreign member.');
} catch (DomainException) {}
compareMembers('LabClients', [$ordered[0], $foreign]);
externalGroup($foreign, '-group', 'LabClients');
if ($service->reconcile($store->document()) !== ['state'=>'current','changes'=>1]
	|| $service->reconcile($store->document()) !== ['state'=>'current','changes'=>0]) {
	throw new RuntimeException('Idempotent native retry failed.');
}
compareMembers('LabClients', $ordered);
$edited = InterfaceGroupForm::Edit->execute($store, ['revision'=>InterfaceGroups::snapshot($store->document())['revision'],
		'id'=>$id, 'name'=>'StudioLab', 'description'=>'Renamed in the management editor', 'members'=>['opt1']],
		static fn () => true, $service);
if ($edited['membership'] !== 'current') {
	throw new RuntimeException('The committed group edit did not reconcile native membership.');
}
compareMembers('LabClients', []);
compareMembers('StudioLab', [$second]);
externalGroup($second, '-group', 'StudioLab');
try {
	$service->reconcile($store->document());
	throw new LogicException('External removal of stable membership was ignored.');
} catch (DomainException) {}
compareMembers('StudioLab', []);
externalGroup($second, 'group', 'StudioLab');
$store->editDocument(static fn(DOMDocument $doc) => InterfaceGroups::remove($doc, InterfaceGroups::snapshot($doc)['revision'], $id));
$service->reconcile($store->document());
compareMembers('StudioLab', []);
echo "Isolated native crash recovery, ownership refusal, rename, delete, manual drift and idempotence passed.\n";
