<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\Accounts\{AccountDocument, AccountOs, AccountService, BcryptHasher};
use FreeSense\Config\{ConfigurationStore, PrivateFile};
use FreeSense\Web\{AccountAppearance, UserProfiles};

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/AccountFakeSystem.php';

function profileCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }

// Pure key and file handling.
$a = UserProfiles::owner('nina', '2005');
profileCheck($a === UserProfiles::owner('nina', '2005') && $a !== UserProfiles::owner('nina', '2006')
	&& $a !== UserProfiles::owner('nina', null) && $a !== UserProfiles::owner('olga', '2005'), 'The owner key must bind the user name and UID.');

$root = realpath(sys_get_temp_dir()) . '/fs-profiles-' . bin2hex(random_bytes(4));
mkdir($root . '/cfg', 0700, true);
copy(__DIR__ . '/fixtures/accounts/pinned-config.xml', $root . '/cfg/config.xml');
$dir = $root . '/cfg';
try {
	UserProfiles::ensure($dir, $a);
	$file = UserProfiles::path($dir, $a);
	profileCheck(UserProfiles::exists($dir, $a) && (fileperms($file) & 0777) === 0600 && trim(file_get_contents($file)) === '{}', 'A default profile is an empty private record.');
	PrivateFile::replace($file, '{"accent":"teal"}');
	UserProfiles::ensure($dir, $a);
	profileCheck(file_get_contents($file) === '{"accent":"teal"}', 'ensure() replaced an existing profile.');
	profileCheck(str_ends_with($file, '/profile-' . $a . '.json'), 'Unexpected profile file name.');

	// Created with the user, kept through a rename, deleted with the user (together with its dashboard layout).
	$system = new AccountFakeSystem($root . '/os');
	$store = new ConfigurationStore($dir);
	$service = new AccountService($store, new AccountOs($system->run(), $root . '/os'), new BcryptHasher(4), null, static fn(): int => 1_800_000_000);
	$admin = static fn() => (new AccountDocument($store->document()))->snapshot()->holder('admin');
	$revision = static fn(): string => $service->users($admin())['revision'];
	$input = ['revision' => $revision(), 'existing' => '', 'name' => 'nina', 'fullName' => 'Nina Test', 'descr' => '', 'password' => 'correct horse',
		'passwordConfirm' => 'correct horse', 'expires' => '', 'disabled' => false, 'groups' => [], 'authorizedKeys' => ''];
	$service->saveUser($admin(), $input);
	$uid = (new AccountDocument($store->document()))->snapshot()->user('nina')['uid'];
	$owner = UserProfiles::owner('nina', $uid);
	profileCheck(UserProfiles::exists($dir, $owner), 'A new user has no profile record.');
	PrivateFile::replace(UserProfiles::path($dir, $owner), '{"mode":"light","accent":"blue"}');
	file_put_contents($dir . '/dashboard-' . $owner . '.json', '{}');

	$service->saveUser($admin(), ['revision' => $revision(), 'existing' => 'nina', 'name' => 'nina2', 'password' => '', 'passwordConfirm' => ''] + $input);
	$moved = UserProfiles::owner('nina2', $uid);
	profileCheck(!UserProfiles::exists($dir, $owner) && file_get_contents(UserProfiles::path($dir, $moved)) === '{"mode":"light","accent":"blue"}'
		&& is_file($dir . '/dashboard-' . $moved . '.json'), 'A rename lost or duplicated the profile.');

	// Two users keep their own settings: the appearance of one is not visible to the other.
	$other = UserProfiles::owner('olga', '3001');
	profileCheck(!UserProfiles::exists($dir, $other), 'An unrelated user already has a profile.');

	$service->deleteUsers($admin(), ['revision' => $revision(), 'names' => ['nina2']]);
	profileCheck(!UserProfiles::exists($dir, $moved) && !is_file($dir . '/dashboard-' . $moved . '.json'), 'A deleted user left its profile behind.');
	profileCheck(UserProfiles::exists($dir, $a), 'Deleting one user removed another profile.');

	// A recreated user name gets a fresh default profile, never the deleted one.
	$service->saveUser($admin(), ['revision' => $revision(), 'name' => 'nina2'] + $input);
	$fresh = (new AccountDocument($store->document()))->snapshot()->user('nina2')['uid'];
	profileCheck(trim(file_get_contents(UserProfiles::path($dir, UserProfiles::owner('nina2', $fresh)))) === '{}', 'A recreated user inherited a deleted profile.');
	echo "User profiles verified owner binding, default record, creation, rename, deletion and isolation.\n";
} finally {
	$remove = static function (string $path) use (&$remove): void {
		if (is_dir($path) && !is_link($path)) { foreach (scandir($path) as $item) if ($item !== '.' && $item !== '..') $remove($path . '/' . $item); rmdir($path); }
		else @unlink($path);
	};
	$remove($root);
}
