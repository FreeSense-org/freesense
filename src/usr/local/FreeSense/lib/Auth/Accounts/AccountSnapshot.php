<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/**
 * The users and groups in the configuration, as plain data.
 * User: name, uid, scope (system|user), disabled, priv (list of direct privileges).
 * Group: name, scope (system|local|remote), gid, members (list of UIDs), priv.
 * Membership is by UID; every user belongs to the `all` group.
 */
final readonly class AccountSnapshot {
	public const string ADMIN_GROUP = 'admins';
	public const string ALL_GROUP = 'all';
	public const string ALL_GID = '1998';

	/**
	 * @param list<array{name:string,uid:string,scope:string,disabled:bool,priv:list<string>}> $users
	 * @param list<array{name:string,scope:string,gid:string,members:list<string>,priv:list<string>}> $groups
	 */
	public function __construct(public array $users, public array $groups) {}

	/** @return array{name:string,uid:string,scope:string,disabled:bool,priv:list<string>}|null */
	public function user(string $name): ?array {
		foreach ($this->users as $user) {
			if ($user['name'] === $name) {
				return $user;
			}
		}
		return null;
	}

	/** @return array{name:string,scope:string,gid:string,members:list<string>,priv:list<string>}|null */
	public function group(string $name): ?array {
		foreach ($this->groups as $group) {
			if ($group['name'] === $name) {
				return $group;
			}
		}
		return null;
	}

	/** @return list<string> group names the user belongs to, `all` included */
	public function groupsOf(string $uid): array {
		$names = [];
		foreach ($this->groups as $group) {
			if ($group['name'] === self::ALL_GROUP || in_array($uid, $group['members'], true)) {
				$names[] = $group['name'];
			}
		}
		return $names;
	}

	/**
	 * Direct privileges plus those of $groups (default: the user's current groups).
	 * @param array{name:string,uid:string,scope:string,disabled:bool,priv:list<string>} $user
	 * @param list<string>|null $groups
	 * @return list<string>
	 */
	public function userPrivileges(array $user, ?array $groups = null): array {
		$groups ??= $user['uid'] === '' ? [self::ALL_GROUP] : $this->groupsOf($user['uid']);
		$groups[] = self::ALL_GROUP;
		$privileges = $user['priv'];
		foreach ($this->groups as $group) {
			if (in_array($group['name'], $groups, true)) {
				array_push($privileges, ...$group['priv']);
			}
		}
		return array_values(array_unique($privileges));
	}

	/** @return list<string> UIDs in the admins group */
	public function adminMembers(): array {
		return $this->group(self::ADMIN_GROUP)['members'] ?? [];
	}

	public function holder(string $name): ?PrivilegeHolder {
		$user = $this->user($name);
		return $user === null ? null : new PrivilegeHolder($name, $user['uid'], $this->userPrivileges($user));
	}
}
