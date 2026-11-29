<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* A replaced configuration (import, restore, USB, console) makes the system accounts follow it, or saves nothing. */
use FreeSense\Auth\Accounts\{AccountOs,AccountsNotApplied,AccountService,BcryptHasher,ConfigurationReplacement};
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\UsbKey;
use FreeSense\Config\UsbSettings;
use FreeSense\Console\ConsoleActions;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/AccountFakeSystem.php';

function replaced(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
const KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f';

$hash = static fn(string $label): string => password_hash($label, PASSWORD_BCRYPT, ['cost' => 4]);
$user = static function (string $name, string $uid, string $password, string $extra = '') use ($hash): string {
	return "<user><name>$name</name><descr>$name</descr><scope>" . ($uid === '0' ? 'system' : 'user') . "</scope><uid>$uid</uid>"
		. ($password === '' ? '' : '<bcrypt-hash>' . $hash($password) . '</bcrypt-hash>') . "<priv>user-shell-access</priv>$extra</user>";
};
$config = static function (string $users, array $members = ['0'], string $groups = ''): string {
	return '<freesense format="2.0"><system><group><name>all</name><scope>system</scope><gid>1998</gid></group><group><name>admins</name><scope>system</scope><gid>1999</gid>'
		. implode('', array_map(static fn(string $uid): string => "<member>$uid</member>", $members)) . "<priv>page-all</priv></group>$groups$users</system></freesense>";
};
$keys = '<authorizedkeys>' . base64_encode(KEY . " test\n") . '</authorizedkeys>';
$before = $config($user('admin', '0', 'old-admin') . $user('bob', '2000', 'bob-old', $keys) . $user('carol', '2001', 'carol-old', $keys),
	groups: '<group><name>operators</name><scope>local</scope><gid>2100</gid><member>2000</member></group>');
// bob is gone, carol has a new password and no key, dora is new.
$after = $config($user('admin', '0', 'new-admin') . $user('carol', '2001', 'carol-new') . $user('dora', '2002', 'dora-new'));

function machine(string $xml): array {
	$root = sys_get_temp_dir() . '/fs-replace-' . bin2hex(random_bytes(5));
	mkdir("$root/cfg", 0700, true);
	$store = new ConfigurationStore("$root/cfg");
	$store->save('<freesense format="2.0"><system/></freesense>');
	$system = new AccountFakeSystem("$root/os");
	$system->users['root'] = ['name' => 'root', 'hash' => 'unset', 'uid' => '0', 'gid' => '0', 'comment' => '', 'home' => '/root', 'shell' => '/bin/sh'];
	$system->users['svc'] = ['name' => 'svc', 'hash' => '*', 'uid' => '120', 'gid' => '120', 'comment' => '', 'home' => '/nonexistent', 'shell' => '/sbin/nologin'];
	$system->persist();
	$service = new AccountService($store, new AccountOs($system->run(), "$root/os"), new BcryptHasher(4));
	$store->save($xml);
	$service->synchronizeAccounts();
	return [$store, $system, new ConfigurationReplacement($store, $service), $root, $service];
}
$password = static fn(AccountFakeSystem $system, string $name, string $plain): bool => password_verify($plain, $system->users[$name]['hash']);
$check = static function (AccountFakeSystem $system, string $root, string $path) use ($password): void {
	replaced(!isset($system->users['bob']) && !is_dir("$root/os/home/bob"), "$path: a removed user keeps no account and no key.");
	replaced($password($system, 'carol', 'carol-new') && !$password($system, 'carol', 'carol-old'), "$path: the old password stops working.");
	replaced(!is_file("$root/os/home/carol/.ssh/authorized_keys"), "$path: a key the configuration no longer has is removed.");
	replaced($password($system, 'dora', 'dora-new'), "$path: a new user gets an account.");
	replaced($password($system, 'admin', 'new-admin') && $password($system, 'root', 'new-admin'), "$path: admin and root follow the new password.");
	replaced(array_column($system->groups, 'name') === ['all', 'admins'] && isset($system->users['svc']), "$path: removed groups go, system accounts stay.");
};

// The replacement itself.
[$store, $system, $replacement, $root] = machine($before);
replaced(isset($system->users['bob']) && is_file("$root/os/home/bob/.ssh/authorized_keys"), 'The starting accounts exist.');
$warnings = $replacement->replace(static fn(): string => $after);
$check($system, $root, 'replace');
replaced($warnings === [] && str_contains($store->read(), 'dora'), 'The configuration is saved.');

// A boot after a restore removes accounts the restored configuration does not name.
[$store, $system, , $root, $service] = machine($before);
$store->save($after);
$service->synchronizeAccounts();
$check($system, $root, 'boot');

// USB import.
[$store, $system, $replacement, $root] = machine($before);
$usb = new UsbSettings(new UsbKey(), $store, 'fw', static fn(): int => time(), $replacement);
$usb->apply(['xml' => $after, 'report' => [], 'original' => null]);
$check($system, $root, 'USB');

// A failed system change saves nothing and puts the accounts back.
[$store, $system, $replacement, $root] = machine($before);
$state = $system->state();
$saved = $store->read();
$system->failOn = 'useradd -q -m -u 2002';
try {
	$replacement->replace(static fn(): string => $after);
	replaced(false, 'The failure is reported.');
} catch (AccountsNotApplied $failure) {
	replaced(str_starts_with($failure->getMessage(), 'Nothing was changed.'), 'The operator is told nothing changed.');
}
replaced($store->read() === $saved && isset($system->users['bob']) && $system->state()['users']['carol']['hash'] === $state['users']['carol']['hash'],
	'Configuration and accounts are as before.');

// A configuration may not rewrite a system account or take its ID.
foreach (['name of a service account' => $user('svc', '2003', 'x'), 'ID of a system account' => $user('eve', '120', 'x')] as $label => $extra) {
	[$store, $system, $replacement] = machine($before);
	$state = $system->state();
	try {
		$replacement->replace(static fn(): string => $config($user('admin', '0', 'new-admin') . $extra));
		replaced(false, "Refused: $label.");
	} catch (AccountsNotApplied) {
		replaced($system->state() === $state, "Nothing changes for the $label.");
	}
}

// Another administrator but no admin password: admin and root are switched off. No administrator at all: left for recovery.
[, $system, $replacement] = machine($before);
$replacement->replace(static fn(): string => $config($user('admin', '0', '') . $user('carol', '2001', 'carol-new'), ['2001']));
replaced(!$password($system, 'admin', 'old-admin') && !$password($system, 'root', 'old-admin'), 'The old administrator password stops working.');
[, $system, $replacement] = machine($before);
$warnings = $replacement->replace(static fn(): string => $config($user('admin', '0', '')));
replaced($password($system, 'admin', 'old-admin') && $password($system, 'root', 'old-admin') && !isset($system->users['bob'])
	&& str_contains(implode(' ', $warnings), 'console'), 'Without any administrator the owner keeps admin, and is told.');

// Names that swap their IDs.
[, $system, $replacement] = machine($before);
$replacement->replace(static fn(): string => $config($user('admin', '0', 'new-admin') . $user('bob', '2001', 'b') . $user('carol', '2000', 'c')));
replaced($system->users['bob']['uid'] === '2001' && $system->users['carol']['uid'] === '2000', 'Swapped IDs are applied.');

// Console option 15, restore from the history.
[$store, $system, $replacement, $root] = machine($before);
$replacement->replace(static fn(): string => $after);
$id = array_key_first($store->recentBackups());
$actions = new ConsoleActions(store: $store, replacement: $replacement);
$actions->run(15, "RESTORE $id");
replaced(isset($system->users['bob']) && !isset($system->users['dora']) && $password($system, 'carol', 'carol-old'), 'A console restore synchronizes the accounts.');

// Outside the appliance's configuration directory the machine's accounts are never touched.
replaced(!ConfigurationReplacement::appliance($store), 'A scratch directory is not the appliance.');

echo "A replaced configuration brings the system accounts along, reports failures and never removes the last way in.\n";
