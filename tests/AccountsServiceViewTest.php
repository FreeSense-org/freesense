<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * The User Manager commands and reads against the real AccountService (with the fake FreeBSD account database of
 * AccountServiceTest), loaded from a configuration in the pinned format. Proves the WebUI request and response
 * shapes are the ones the service accepts and returns, and that an edit leaves unrelated sections untouched.
 */
use FreeSense\Auth\Accounts\AccountOs;
use FreeSense\Auth\Accounts\AccountService;
use FreeSense\Auth\Accounts\BcryptHasher;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Accounts\AccountsForm;
use FreeSense\Http\Accounts\AccountsView;
use FreeSense\Http\FormError;
use FreeSense\Http\ManagementRoute;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require __DIR__ . '/AccountFakeSystem.php';

function checkView(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$root = sys_get_temp_dir() . '/accounts-ui-' . bin2hex(random_bytes(4));
mkdir($root . '/cfg', 0700, true);
try {
	$secret = str_repeat('B', 43);
	$document = new DOMDocument();
	$document->load(__DIR__ . '/fixtures/accounts/pinned-users-ui.xml');
	$path = new DOMXPath($document);
	foreach (['admin', 'alice'] as $owner) {
		$entry = $path->query("/freesense/system/user[name='$owner']")->item(0);
		$entry->appendChild($document->createElement('priv', 'page-system-restapi-keys'));
		foreach (['page-system-groupmanager', 'page-system-usermanager-addprivs', 'page-system-usermanager-passwordmg'] as $grant) {
			$entry->appendChild($document->createElement('priv', $grant));
		}
	}
	foreach (['admin' => '000000000001', 'alice' => '000000000002'] as $owner => $id) {
		$key = $document->createElement('apitoken');
		foreach (['username' => $owner, 'id' => $id, 'scopes' => '', 'hash' => hash('sha256', $secret)] as $name => $value) {
			$key->appendChild($document->createElement($name, $value));
		}
		$path->query('/freesense/restapi')->item(0)->appendChild($key);
	}
	$store = new ConfigurationStore($root . '/cfg');
	$store->save($document->saveXML());
	$system = new AccountFakeSystem($root . '/os');
	foreach (['admin' => ['0', 'System Administrator'], 'alice' => ['2000', 'Alice'], 'bob.old' => ['2002', '']] as $name => [$uid, $comment]) {
		$system->users[$name] = ['name' => $name, 'hash' => '*', 'uid' => $uid, 'gid' => '65534', 'comment' => $comment, 'home' => "/home/$name", 'shell' => '/bin/tcsh'];
		mkdir("$root/os/home/$name/.ssh", 0700, true);
	}
	$service = new AccountService($store, new AccountOs($system->run(), $root . '/os'), new BcryptHasher(4), null, static fn(): int => 1_800_000_000);
	$as = static fn(string $owner, string $id): callable => static fn(DOMDocument $doc): ApiIdentity => ApiIdentity::authenticate($doc, "Bearer fsk_{$id}_$secret", time())
		?? throw new FormError(403, 'forbidden', 'Access changed. Sign in again.');
	$admin = $as('admin', '000000000001');
	$alice = $as('alice', '000000000002');
	$caller = static fn(callable $authorize) => AccountsView::holder($store->document(), $authorize($store->document()));
	$read = static function (ManagementRoute $route, array $query, callable $authorize) use ($service, $caller): array {
		$response = AccountsView::read($route, $query, $service, $caller($authorize))->packet();
		return [$response['status'], $response['body']['data'] ?? $response['body']];
	};

	// 1. Reads: the pinned users and groups, nothing secret.
	[$status, $users] = $read(ManagementRoute::AccountUsers, [], $admin);
	checkView($status === 200 && array_column($users['users'], 'name') === ['admin', 'alice', 'bob.old'], 'The pinned users must be listed.');
	$byName = array_column($users['users'], null, 'name');
	checkView($byName['alice']['fullName'] === 'Alice <b>Example</b>' && $byName['alice']['expires'] === '12/31/2030' && $byName['alice']['groups'] === ['Remote Ops']
		&& $byName['bob.old']['disabled'] === true && $byName['admin']['canDelete'] === false && $byName['alice']['canDelete'] === true, 'The pinned user fields differ.');
	checkView(!str_contains(json_encode($users), '$2y$') && preg_match('/hash/i', json_encode($users)) === 0, 'A hash was listed.');
	[$status, $detail] = $read(ManagementRoute::AccountUser, ['name' => 'alice'], $admin);
	checkView($status === 200 && $detail['name'] === 'alice' && is_int($detail['authorizedKeys']) && str_contains($detail['authorizedKeysText'], 'ssh-ed25519')
		&& in_array('page-system-usermanager', $detail['directPrivileges'], true), 'The user detail differs from what the editor reads.');
	$sources = array_column($detail['privileges'], 'source', 'id');
	checkView(($sources['page-system-usermanager'] ?? '') === 'direct' && ($sources['page-status-services'] ?? '') === 'Remote Ops', 'The privilege sources differ.');
	[$status, $groups] = $read(ManagementRoute::AccountGroups, [], $admin);
	$byGroup = array_column($groups['groups'], null, 'name');
	checkView(array_keys($byGroup) === ['admins', 'all', 'Remote Ops'] && $byGroup['Remote Ops']['scope'] === 'remote' && $byGroup['Remote Ops']['members'] === ['alice']
		&& $byGroup['all']['canDelete'] === false && $byGroup['Remote Ops']['canDelete'] === true, 'The pinned groups differ.');
	[$status, $group] = $read(ManagementRoute::AccountGroup, ['name' => 'Remote Ops'], $admin);
	checkView($status === 200 && $group['gid'] === '2001' && $group['directPrivileges'] === ['page-status-services'], 'The group detail differs.');
	[$status] = $read(ManagementRoute::AccountUser, ['name' => 'nobody'], $admin);
	checkView($status === 404, 'An unknown user must answer 404.');
	[$status, $catalogue] = $read(ManagementRoute::AccountPrivileges, [], $admin);
	checkView($status === 200 && isset($catalogue['privileges'][0]['id'], $catalogue['privileges'][0]['label'], $catalogue['privileges'][0]['held']), 'The catalogue differs.');

	// 1b. A caller without page-all can not grant what it does not hold: the service refuses and the command answers 403.
	[, $users] = $read(ManagementRoute::AccountUsers, [], $admin);
	try {
		AccountsForm::SaveUser->execute($store, ['revision' => $users['revision'], 'existing' => 'bob.old', 'name' => 'bob.old', 'fullName' => '',
			'password' => '', 'passwordConfirm' => '',
			'expires' => '', 'disabled' => true, 'groups' => ['admins'], 'authorizedKeys' => ''], $alice, $service);
		throw new RuntimeException('An escalation was accepted.');
	} catch (FormError $error) {
		checkView($error->status === 403 && $error->reason === 'privilege_escalation'
			&& str_contains($error->getMessage(), 'page-all'), "Unexpected refusal {$error->status} {$error->reason}.");
	}

	// The last administrator can not leave the admins group.
	try {
		AccountsForm::SaveUser->execute($store, ['revision' => $users['revision'], 'existing' => 'admin', 'name' => 'admin', 'fullName' => 'System Administrator', 'password' => '',
			'passwordConfirm' => '', 'expires' => '', 'disabled' => false, 'groups' => [], 'authorizedKeys' => ''], $admin, $service);
		throw new RuntimeException('The last administrator was removed from admins.');
	} catch (FormError $error) {
		checkView($error->status === 409 && $error->reason === 'account_protected'
			&& str_contains($error->getMessage(), 'last member'), "Unexpected status {$error->status} for the last administrator.");
	}

	// 2. A save through the registered command. The unrelated sections stay byte for byte.
	$section = static function (string $tag): string {
		global $store;
		preg_match('~<' . $tag . '>.*?</' . $tag . '>~s', $store->document()->saveXML(), $match);
		return $match[0] ?? '';
	};
	$before = [$section('hostname'), $section('restapi'), $section('version')];
	[, $users] = $read(ManagementRoute::AccountUsers, [], $admin);
	$edit = ['revision' => $users['revision'], 'existing' => 'alice', 'name' => 'alice', 'fullName' => 'Alice Updated', 'password' => '', 'passwordConfirm' => '',
		'expires' => '01/02/2031', 'disabled' => false, 'groups' => ['admins'], 'authorizedKeys' => ''];
	$receipt = AccountsForm::SaveUser->execute($store, $edit, $admin, $service);
	checkView($receipt['message'] === 'Saved user alice.' && preg_match('/\A[0-9a-f]{64}\z/', $receipt['revision']) === 1, 'The save receipt differs.');
	[, $detail] = $read(ManagementRoute::AccountUser, ['name' => 'alice'], $admin);
	checkView($detail['fullName'] === 'Alice Updated' && $detail['groups'] === ['admins', 'Remote Ops'] && $detail['expires'] === '01/02/2031',
		'The save did not persist (a remote group membership stays as it was).');
	checkView([$section('hostname'), $section('restapi'), $section('version')] === $before, 'An unrelated section changed.');
	checkView(str_contains($store->document()->saveXML(), '<custom_unknown_element>kept</custom_unknown_element>'), 'An unknown child element of a user was lost.');
	checkView($store->document()->getElementsByTagName('bcrypt-hash')->item(1)
		->textContent === '$2y$12$abcdefghijklmnopqrstuuYhI0Lw3X1b0rQ7c1yqC8N0rKq1f8n9e', 'A password hash changed without a new password.');

	// A revision older than the last save is refused.
	try {
		AccountsForm::SaveUser->execute($store, ['revision' => $users['revision']] + $edit, $admin, $service);
		throw new RuntimeException('A stale revision was accepted.');
	} catch (FormError $error) {
		checkView($error->status === 409 && $error->reason === 'revision_conflict', 'A stale revision must answer 409.');
	}
	// 4. Create, add a privilege, then bulk delete.
	[, $users] = $read(ManagementRoute::AccountUsers, [], $admin);
	$new = ['revision' => $users['revision'], 'existing' => '', 'name' => 'fstest_dave', 'fullName' => 'Dave', 'password' => 'longenough1', 'passwordConfirm' => 'longenough1',
		'expires' => '', 'disabled' => false, 'groups' => [], 'authorizedKeys' => ''];
	$created = AccountsForm::SaveUser->execute($store, $new, $admin, $service);
	$added = AccountsForm::AddPrivileges->execute($store, ['revision' => $created['revision'], 'target' => 'user', 'name' => 'fstest_dave',
		'privileges' => ['page-status-services']], $admin, $service);
	checkView(str_contains($added['message'], 'Added 1 privilege'), 'The privilege was not added.');
	[, $detail] = $read(ManagementRoute::AccountUser, ['name' => 'fstest_dave'], $admin);
	checkView(array_column($detail['privileges'], 'id') === ['page-status-services'], 'The added privilege is not listed.');
	$removed = AccountsForm::RemovePrivilege->execute($store, ['revision' => $added['revision'], 'target' => 'user', 'name' => 'fstest_dave',
		'privilege' => 'page-status-services'], $admin, $service);
	$deleted = AccountsForm::DeleteUsers->execute($store, ['revision' => $removed['revision'], 'names' => ['fstest_dave']], $admin, $service);
	checkView($deleted['message'] === 'Deleted user fstest_dave.', 'The bulk delete message differs.');
	// Groups: a new local group with members, then its removal.
	$group = AccountsForm::SaveGroup->execute($store, ['revision' => $deleted['revision'], 'existing' => '', 'name' => 'fstest_ops', 'description' => 'Test', 'scope' => 'local',
		'members' => ['alice']], $admin, $service);
	AccountsForm::DeleteGroups->execute($store, ['revision' => $group['revision'], 'names' => ['fstest_ops']], $admin, $service);
	// The password page demands the current password.
	try {
		AccountsForm::ChangeOwnPassword->execute($store, ['current' => 'not-the-password', 'new' => 'longenough2', 'confirm' => 'longenough2'], $alice, $service);
		throw new RuntimeException('A wrong current password was accepted.');
	} catch (FormError $error) {
		checkView($error->status === 422 && isset($error->fields['current']), 'A wrong current password must be a field error.');
	}
	checkView(!str_contains(implode("
", [...$system->log, ...$system->stdin]), 'longenough'), 'A plaintext password reached the OS boundary.');
	echo "User Manager commands and reads agree with the real AccountService on a pinned-format configuration.\n";
} finally {
	exec('rm -rf ' . escapeshellarg($root));
}
