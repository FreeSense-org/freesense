<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/**
 * The rules every user and group change must pass, whichever entry point asks:
 * no privilege escalation, protected system accounts, the last administrator stays.
 * Each check returns a Refusal, or null when the change is allowed.
 */
final readonly class AccountGuard {
	public function __construct(private AccountSnapshot $accounts) {}

	/** @param list<string> $privileges */
	public function grantRefusal(PrivilegeHolder $caller, array $privileges): ?Refusal {
		$missing = $caller->missing($privileges);
		return $missing === [] ? null : new Refusal(403, 'Only privileges the current user holds can be granted. Not held: ' . implode(', ', $missing) . '.');
	}

	public function manageUserRefusal(PrivilegeHolder $caller, string $name): ?Refusal {
		$user = $this->accounts->user($name);
		if ($user === null) {
			return new Refusal(409, "No such user $name.");
		}
		$missing = $caller->missing($this->accounts->userPrivileges($user));
		return $missing === [] ? null : new Refusal(403,
			"User $name holds privileges the current user does not hold (" . implode(', ', $missing) . '), so the current user cannot change it.');
	}

	public function manageGroupRefusal(PrivilegeHolder $caller, string $name): ?Refusal {
		$group = $this->accounts->group($name);
		if ($group === null) {
			return new Refusal(409, "No such group $name.");
		}
		$missing = $caller->missing($group['priv']);
		return $missing === [] ? null : new Refusal(403,
			"Group $name grants privileges the current user does not hold (" . implode(', ', $missing) . '), so the current user cannot change it.');
	}

	/**
	 * Whether the caller may change what a group imposes on its members (the two-factor requirement): every one of them,
	 * everyone for `all`, must be within the caller's reach. Who a remote group applies to is only known at sign-in.
	 */
	public function membersRefusal(PrivilegeHolder $caller, string $name): ?Refusal {
		$group = $this->accounts->group($name);
		if ($group === null) {
			return new Refusal(409, "No such group $name.");
		}
		if ($caller->superuser()) {
			return null;
		}
		if ($group['scope'] === 'remote') {
			return new Refusal(403, "Group $name is filled by an authentication server, so only an administrator with all pages may change it.");
		}
		return $this->reachRefusal($caller, $name === AccountSnapshot::ALL_GROUP ? array_column($this->accounts->users, 'uid') : $group['members']);
	}

	/** @param list<string> $uids users the caller must all be able to manage */
	public function reachRefusal(PrivilegeHolder $caller, array $uids): ?Refusal {
		foreach ($this->accounts->users as $user) {
			if (in_array($user['uid'], $uids, true) && ($refusal = $this->manageUserRefusal($caller, $user['name'])) !== null) {
				return $refusal;
			}
		}
		return null;
	}

	/** Removing $uid from the admins group must leave at least one member. */
	public function lastAdminRefusal(string $uid): ?Refusal {
		$members = $this->accounts->adminMembers();
		if (in_array($uid, $members, true) && count($members) <= 1) {
			return new Refusal(409, 'The last member of the ' . AccountSnapshot::ADMIN_GROUP . ' group cannot be removed from it.');
		}
		return null;
	}

	public function deleteUserRefusal(PrivilegeHolder $caller, string $name): ?Refusal {
		$user = $this->accounts->user($name);
		if ($user === null) {
			return new Refusal(409, "No such user $name.");
		}
		if ($user['scope'] === 'system') {
			return new Refusal(409, "Cannot delete user $name because it is a system user.");
		}
		if ($name === $caller->name) {
			return new Refusal(409, "Cannot delete user $name because you are currently logged in as that user.");
		}
		return $this->manageUserRefusal($caller, $name) ?? $this->lastAdminRefusal($user['uid']);
	}

	/**
	 * @param string|null $existing the current user name, null for a new user
	 * @param list<string> $groups the groups the user will belong to
	 * @param list<string> $directPrivileges the privileges the user will hold directly
	 */
	public function saveUserRefusal(PrivilegeHolder $caller, ?string $existing, string $newName, bool $disabled, array $groups, array $directPrivileges): ?Refusal {
		$user = $existing === null ? null : $this->accounts->user($existing);
		if ($existing !== null && $user === null) {
			return new Refusal(409, "No such user $existing.");
		}
		if ($user !== null) {
			if (($refusal = $this->manageUserRefusal($caller, $existing)) !== null) {
				return $refusal;
			}
			if ($user['scope'] === 'system' && $newName !== $existing) {
				return new Refusal(409, "System user $existing cannot be renamed.");
			}
			if ($disabled) {
				if ($user['scope'] === 'system') {
					return new Refusal(409, "System user $existing cannot be disabled.");
				}
				if ($existing === $caller->name) {
					return new Refusal(409, "Cannot disable user $existing because you are currently logged in as that user.");
				}
			}
			if (!in_array(AccountSnapshot::ADMIN_GROUP, $groups, true) && ($refusal = $this->lastAdminRefusal($user['uid'])) !== null) {
				return $refusal;
			}
		}
		$after = ['name' => $newName, 'uid' => $user['uid'] ?? '', 'scope' => 'user', 'disabled' => $disabled, 'priv' => $directPrivileges];
		return $this->grantRefusal($caller, $this->accounts->userPrivileges($after, $groups));
	}

	/** @param list<string> $usedBy what still refers to the group (for example IPsec group authentication) */
	public function deleteGroupRefusal(PrivilegeHolder $caller, string $name, array $usedBy = []): ?Refusal {
		$group = $this->accounts->group($name);
		if ($group === null) {
			return new Refusal(409, "No such group $name.");
		}
		if ($group['scope'] === 'system') {
			return new Refusal(409, "Cannot delete group $name because it is a system group.");
		}
		if ($usedBy !== []) {
			return new Refusal(409, "Group $name is in use (" . implode(', ', $usedBy) . ') and cannot be deleted.');
		}
		return $this->manageGroupRefusal($caller, $name);
	}

	/**
	 * @param string|null $existing the current group name, null for a new group
	 * @param list<string> $members UIDs; the `all` group's members are fixed and not checked
	 * @param list<string> $copiedPrivileges privileges a duplicated group would carry (new groups only)
	 */
	public function saveGroupRefusal(PrivilegeHolder $caller, ?string $existing, string $newName, array $members, array $copiedPrivileges = []): ?Refusal {
		$group = $existing === null ? null : $this->accounts->group($existing);
		if ($existing !== null && $group === null) {
			return new Refusal(409, "No such group $existing.");
		}
		if ($group === null) {
			return $this->grantRefusal($caller, $copiedPrivileges);
		}
		if (($refusal = $this->manageGroupRefusal($caller, $existing)) !== null) {
			return $refusal;
		}
		if ($group['scope'] === 'system' && $newName !== $existing) {
			return new Refusal(409, "System group $existing cannot be renamed.");
		}
		$fixed = $group['gid'] === AccountSnapshot::ALL_GID;
		if ($existing === AccountSnapshot::ADMIN_GROUP && !$fixed && $members === []) {
			return new Refusal(409, 'The last member of the ' . AccountSnapshot::ADMIN_GROUP . ' group cannot be removed from it.');
		}
		return null;
	}

	/** @param list<string> $privileges */
	public function addGroupPrivilegesRefusal(PrivilegeHolder $caller, string $name, array $privileges): ?Refusal {
		return $this->manageGroupRefusal($caller, $name) ?? $this->grantRefusal($caller, $privileges);
	}
}
