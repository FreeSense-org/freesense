<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* "Password protect the console menu": when the console asks, who may answer, and the recovery cases that stay open. */
use FreeSense\Auth\Accounts\BcryptHasher;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Console\ConsoleLock;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkLock(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$hasher = new BcryptHasher(4);
$directory = realpath(sys_get_temp_dir()) . '/fs-console-lock-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
$store = new ConfigurationStore($directory);
$store->initialize();
$config = static function (bool $protected, ?string $adminHash = null) use ($store, $hasher): void {
	$user = static fn(string $name, string $scope, int $uid, string $hash, string $extra = ''): string
		=> "<user><name>$name</name><scope>$scope</scope><uid>$uid</uid><bcrypt-hash>$hash</bcrypt-hash>$extra</user>";
	$store->save('<freesense format="2.0"><system>' . ($protected ? '<disableconsolemenu/>' : '')
		. $user('admin', 'system', 0, $adminHash ?? $hasher->hash('console-admin-pass'))
		. $user('viewer', 'user', 2000, $hasher->hash('viewer-pass'), '<priv>page-dashboard-all</priv>') . '</system></freesense>');
};
/** Open with a scripted terminal. @return array{0: bool, 1: int, 2: list<string>} opened, name prompts, log */
$open = static function (array $names, array $passwords, bool $console = true, ?ConsoleLock &$lock = null) use ($store, $hasher): array {
	$log = [];
	$asked = 0;
	$lock = new ConsoleLock($store, $hasher, $console, static function (string $line) use (&$log): void { $log[] = $line; }, static function (): void {});
	$result = $lock->open(static function (string $prompt) use (&$names, &$asked): ?string {
		$asked++;
		return array_shift($names);
	}, static function (string $prompt) use (&$passwords): ?string {
		return array_shift($passwords);
	});
	return [$result, $asked, $log];
};

// The setting off: no prompt at all.
$config(false);
checkLock($open([], []) === [true, 0, []], 'An unprotected console asked for a password.');

// On: the administrator gets in as admin or root.
$config(true);
foreach (['admin', 'root'] as $name) {
	[$ok, $asked] = $open([$name], ['console-admin-pass']);
	checkLock($ok && $asked === 1, "The administrator could not unlock the menu as $name.");
}
// Wrong password, unknown name, a user who is not an administrator, empty and closed input: the menu stays shut.
foreach ([[['admin', 'admin', 'admin'], ['x', 'y', 'z']], [['nobody', 'viewer', 'viewer'], ['console-admin-pass', 'viewer-pass', 'viewer-pass']],
	[['', null, null], []]] as [$names, $passwords]) {
	[$ok, $asked, $log] = $open($names, $passwords);
	checkLock(!$ok && $asked === ConsoleLock::ATTEMPTS, 'A refused entry opened the menu.');
	checkLock(!str_contains(implode("\n", $log), 'admin') && !str_contains(implode("\n", $log), 'pass'), 'The log carries what was entered.');
}
// One unlock lasts for the session; a new session asks again.
$lock = null;
$open(['admin'], ['console-admin-pass'], true, $lock);
checkLock(!$lock->required(), 'An unlocked session asks again.');
[$ok] = $open([], []);
checkLock(!$ok, 'A new session did not ask.');
// Saving the setting while a console is open locks it before its next choice.
$config(false);
$open([], [], true, $lock);
checkLock(!$lock->required(), 'Unprotected.');
$config(true);
checkLock($lock->required(), 'A saved protection did not reach the running console.');

// Recovery stays possible: a root shell is not asked, nor a console without any administrator password or configuration.
checkLock($open([], [], false) === [true, 0, []], 'A root shell was asked.');
$config(true, '');
checkLock($open([], []) === [true, 0, []], 'Without an administrator password the menu must stay open.');
file_put_contents($directory . '/config.xml', 'damaged');
checkLock($open([], []) === [true, 0, []], 'A damaged configuration must not block recovery.');

// The installed console on both physical terminals applies the lock before the first menu and before every choice.
$script = file_get_contents(dirname(__DIR__) . '/src/usr/local/sbin/freesense-console');
checkLock(str_contains($script, 'new ConsoleLock($store, new BcryptHasher(), $session->menuProtectable(posix_getppid()),')
	&& substr_count($script, '$unlock();') === 3 && FreeSense\Console\ConsoleSession::fromArgument('ttyv0')->menuProtectable(1)
	&& FreeSense\Console\ConsoleSession::fromArgument('ttyu0')->menuProtectable(1), 'The console does not apply the lock.');

array_map(unlink(...), array_filter(glob($directory . '/{,.}*', GLOB_BRACE), is_file(...)));
echo "ConsoleLockTest passed\n";

// One malformed user entry does not switch the lock off.
$config(true);
$store->save(str_replace('</system>', '<user><name>broken</name><name>broken</name></user></system>', $store->read()));
checkLock((new ConsoleLock($store, $hasher))->required(), 'A malformed user entry opened the console.');
// The menu lock comes before the first-boot password screen.
$console = file_get_contents(dirname(__DIR__) . '/src/usr/local/sbin/freesense-console');
checkLock(strpos($console, '$unlock();' . "
") < strpos($console, '$adminScreen->needsPassword()'), 'The password screen runs before the console lock.');
echo "The console lock survives a bad entry and guards the first-boot password screen.\n";
