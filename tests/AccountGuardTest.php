<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Auth\Accounts\{AccountGuard, AccountSnapshot, PrivilegeHolder, Refusal};

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$checks = 0;
function verify(bool $result, string $message): void {
	global $checks;
	$checks++;
	if (!$result) {
		throw new RuntimeException($message);
	}
}
function status(?Refusal $refusal): ?int {
	return $refusal?->status;
}

$user = static fn(string $name, string $uid, string $scope = 'user', array $priv = [], bool $disabled = false): array
	=> ['name' => $name, 'uid' => $uid, 'scope' => $scope, 'disabled' => $disabled, 'priv' => $priv];
$group = static fn(string $name, string $gid, string $scope, array $members, array $priv): array
	=> ['name' => $name, 'scope' => $scope, 'gid' => $gid, 'members' => $members, 'priv' => $priv];

$accounts = new AccountSnapshot(
	[$user('admin', '0', 'system'), $user('ops', '2000', 'user', ['page-firewall']), $user('senior', '2001', 'user', [], false),
		$user('intern', '2002', 'user'), $user('second', '2003', 'user')],
	[$group('all', '1998', 'system', [], ['page-dashboard-all']), $group('admins', '1999', 'system', ['0'], ['page-all']),
		$group('netops', '2100', 'local', ['2001'], ['page-firewall', 'page-dhcp']), $group('readers', '2101', 'local', ['2002'], ['page-status']),
		$group('remote-ops', '2102', 'remote', [], ['page-firewall'])],
);
$guard = new AccountGuard($accounts);

// Snapshot behaviour.
verify($accounts->groupsOf('2001') === ['all', 'netops'], 'Group membership is wrong.');
verify($accounts->userPrivileges($accounts->user('senior')) === ['page-dashboard-all', 'page-firewall', 'page-dhcp'], 'Inherited privileges are wrong.');
verify($accounts->userPrivileges($accounts->user('senior'), ['readers']) === ['page-dashboard-all', 'page-status'], 'Hypothetical groups ignored.');
verify($accounts->holder('nobody') === null && $accounts->holder('admin')?->superuser() === true, 'Holder resolution is wrong.');
verify($accounts->adminMembers() === ['0'], 'Admin members are wrong.');

$root = $accounts->holder('admin');
$ops = $accounts->holder('ops');
$senior = $accounts->holder('senior');

// Grants: only what the caller holds.
verify($guard->grantRefusal($root, ['anything']) === null, 'A superuser could not grant.');
verify($guard->grantRefusal($ops, ['page-firewall']) === null, 'A held privilege could not be granted.');
verify(status($guard->grantRefusal($ops, ['page-firewall', 'page-all'])) === 403, 'An unheld privilege was granted.');
verify(str_contains($guard->grantRefusal($ops, ['page-all'])->message, 'page-all'), 'The refusal does not name the privilege.');

// Managing users and groups needs every privilege the target holds.
verify($guard->manageUserRefusal($senior, 'ops') === null, 'A caller covering the target was refused.');
verify(status($guard->manageUserRefusal($ops, 'senior')) === 403, 'A caller not covering the target could manage it.');
verify(status($guard->manageUserRefusal($ops, 'admin')) === 403 && $guard->manageUserRefusal($root, 'senior') === null, 'Admin management is wrong.');
verify(status($guard->manageUserRefusal($root, 'ghost')) === 409, 'An unknown user was managed.');
verify(status($guard->manageGroupRefusal($ops, 'netops')) === 403 && $guard->manageGroupRefusal($senior, 'remote-ops') === null, 'Group management is wrong.');
verify(status($guard->manageGroupRefusal($root, 'ghost')) === 409, 'An unknown group was managed.');

// Last administrator.
verify(status($guard->lastAdminRefusal('0')) === 409 && $guard->lastAdminRefusal('2000') === null, 'Last admin rule is wrong.');
$twoAdmins = new AccountGuard(new AccountSnapshot($accounts->users, [...array_slice($accounts->groups, 0, 1),
	$group('admins', '1999', 'system', ['0', '2003'], ['page-all']), ...array_slice($accounts->groups, 2)]));
verify($twoAdmins->lastAdminRefusal('0') === null, 'With two admins one may leave.');

// Deleting users.
verify(status($guard->deleteUserRefusal($root, 'admin')) === 409, 'A system user was deleted.');
verify(status($guard->deleteUserRefusal($root, 'ghost')) === 409, 'An unknown user was deleted.');
verify(status($guard->deleteUserRefusal($ops, 'ops')) === 409, 'A caller deleted itself.');
verify(status($guard->deleteUserRefusal($ops, 'senior')) === 403, 'An escalating delete was allowed.');
verify($guard->deleteUserRefusal($root, 'intern') === null && $guard->deleteUserRefusal($senior, 'ops') === null, 'A legitimate delete was refused.');
$soleAdmin = new AccountGuard(new AccountSnapshot([...$accounts->users, $user('boss', '2004')],
	[...array_slice($accounts->groups, 0, 1), $group('admins', '1999', 'system', ['2004'], ['page-all']), ...array_slice($accounts->groups, 2)]));
verify(status($soleAdmin->deleteUserRefusal($root, 'boss')) === 409, 'The last admin could be deleted.');

// Saving users.
$save = static fn(AccountGuard $g, PrivilegeHolder $c, ?string $existing, string $name, bool $disabled, array $groups, array $priv = []): ?int
	=> status($g->saveUserRefusal($c, $existing, $name, $disabled, $groups, $priv));
verify($save($guard, $root, null, 'newbie', false, ['readers']) === null, 'A plain new user was refused.');
verify($save($guard, $ops, null, 'newbie', false, ['readers']) === 403, 'A caller granted a group it does not cover.');
verify($save($guard, $ops, null, 'newbie', false, [], ['page-firewall']) === null, 'A held direct privilege was refused.');
verify($save($guard, $ops, null, 'newbie', false, [], ['page-all']) === 403, 'A direct escalation was allowed.');
verify($save($guard, $senior, 'ops', 'ops', false, ['netops']) === null, 'A covering caller could not edit.');
verify($save($guard, $root, 'admin', 'renamed', false, ['admins']) === 409, 'A system user was renamed.');
verify($save($guard, $root, 'admin', 'admin', true, ['admins']) === 409, 'A system user was disabled.');
verify($save($guard, $senior, 'senior', 'senior', true, ['netops']) === 409, 'A caller disabled itself.');
verify($save($guard, $root, 'ops', 'ops', true, []) === null, 'A user could not be disabled.');
verify($save($guard, $root, 'admin', 'admin', false, ['readers']) === 409, 'The last admin left the admins group.');
verify($save($guard, $root, 'ghost', 'ghost', false, []) === 409, 'An unknown user was edited.');
verify($save($twoAdmins, $root, 'admin', 'admin', false, ['readers']) === null, 'With two admins one could not leave the admins group.');

// Groups.
verify(status($guard->deleteGroupRefusal($root, 'admins')) === 409, 'A system group was deleted.');
verify(status($guard->deleteGroupRefusal($root, 'netops', ['IPsec mobile client group authentication'])) === 409, 'A group in use was deleted.');
verify(status($guard->deleteGroupRefusal($ops, 'netops')) === 403 && $guard->deleteGroupRefusal($senior, 'netops') === null, 'Group delete rules are wrong.');
verify($guard->deleteGroupRefusal($root, 'ghost') !== null, 'An unknown group was deleted.');
verify($guard->saveGroupRefusal($root, null, 'fresh', []) === null, 'A new group was refused.');
verify(status($guard->saveGroupRefusal($ops, null, 'copy', [], ['page-all'])) === 403
	&& $guard->saveGroupRefusal($ops, null, 'copy', [], ['page-firewall']) === null, 'A duplicated group escaped the grant rule.');
verify(status($guard->saveGroupRefusal($root, 'admins', 'renamed', ['0'])) === 409, 'A system group was renamed.');
verify(status($guard->saveGroupRefusal($root, 'admins', 'admins', [])) === 409
	&& $guard->saveGroupRefusal($root, 'admins', 'admins', ['0', '2003']) === null, 'Admins membership rule is wrong.');
verify($guard->saveGroupRefusal($root, 'all', 'all', []) === null, 'The fixed all group was refused.');
verify(status($guard->saveGroupRefusal($ops, 'netops', 'netops', ['2001'])) === 403, 'A caller edited a group beyond its privileges.');
verify(status($guard->saveGroupRefusal($root, 'ghost', 'ghost', [])) === 409, 'An unknown group was saved.');
verify($guard->addGroupPrivilegesRefusal($senior, 'netops', ['page-dhcp']) === null, 'A legitimate privilege add was refused.');
verify(status($guard->addGroupPrivilegesRefusal($senior, 'netops', ['page-all'])) === 403 && status($guard->addGroupPrivilegesRefusal($ops, 'netops', ['page-firewall'])) === 403
	&& status($guard->addGroupPrivilegesRefusal($senior, 'readers', ['page-status'])) === 403, 'Privilege add rules are wrong.');

echo "AccountGuardTest passed ($checks checks)\n";
