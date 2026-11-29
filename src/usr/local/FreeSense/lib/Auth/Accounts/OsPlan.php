<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/** What has to change in the OS to make it match the new configuration. Computed from the before and after maps. */
final readonly class OsPlan {
	/**
	 * @param list<OsUser> $deletedUsers
	 * @param list<array{before:?OsUser,after:OsUser}> $changedUsers
	 * @param list<OsGroup> $deletedGroups
	 * @param list<array{before:?OsGroup,after:OsGroup}> $changedGroups
	 */
	public function __construct(public array $deletedUsers, public array $changedUsers, public array $deletedGroups, public array $changedGroups) {}

	/**
	 * @param array<string,OsUser> $beforeUsers by uid
	 * @param array<string,OsUser> $afterUsers by uid
	 * @param array<string,OsGroup> $beforeGroups by gid
	 * @param array<string,OsGroup> $afterGroups by gid
	 */
	public static function between(array $beforeUsers, array $afterUsers, array $beforeGroups, array $afterGroups): self {
		$deletedUsers = array_values(array_diff_key($beforeUsers, $afterUsers));
		$changedUsers = [];
		foreach ($afterUsers as $uid => $user) {
			if (!isset($beforeUsers[$uid]) || $beforeUsers[$uid] != $user) {
				$changedUsers[] = ['before' => $beforeUsers[$uid] ?? null, 'after' => $user];
			}
		}
		$deletedGroups = array_values(array_diff_key($beforeGroups, $afterGroups));
		$changedGroups = [];
		foreach ($afterGroups as $gid => $group) {
			if (!isset($beforeGroups[$gid]) || $beforeGroups[$gid] != $group) {
				$changedGroups[] = ['before' => $beforeGroups[$gid] ?? null, 'after' => $group];
			}
		}
		return new self($deletedUsers, $changedUsers, $deletedGroups, $changedGroups);
	}

	/**
	 * The plan for a configuration that replaced another one (import, restore, boot after a restore). The old configuration
	 * says nothing reliable about the system, so it starts from the accounts and groups the system has: every one the new
	 * configuration does not name goes, every one it names is written again, password, keys and lock included.
	 * @param array<string,OsUser> $present managed OS users by name (AccountOs::inventory)
	 * @param array<string,OsUser> $users the configured users
	 * @param array<string,OsGroup> $presentGroups managed OS groups by gid
	 * @param array<string,OsGroup> $groups the configured groups by gid
	 * @param bool $keepAdministrator never remove a UID 0 account (the configuration has nobody who could take its place)
	 */
	public static function replacing(array $present, array $users, array $presentGroups, array $groups, bool $keepAdministrator): self {
		$changed = [];
		$named = [];
		foreach ($users as $user) {
			$named[$user->name] = true;
			$was = $present[$user->name] ?? null;
			// Keys "\0" never equals a configured value, so authorized_keys is always written or removed.
			$changed[] = ['before' => new OsUser($user->name, $was->uid ?? $user->uid, '', '', '', false, '', "\0", $was->keepHistory ?? $user->keepHistory),
				'after' => $user];
		}
		$deleted = array_values(array_filter($present, static fn(OsUser $user): bool => !isset($named[$user->name]) && !($keepAdministrator && $user->uid === '0')));
		$changedGroups = array_map(static fn(OsGroup $group): array => ['before' => $presentGroups[$group->gid] ?? null, 'after' => $group], array_values($groups));
		return new self($deleted, $changed, array_values(array_diff_key($presentGroups, $groups)), $changedGroups);
	}

	public function empty(): bool {
		return $this->deletedUsers === [] && $this->changedUsers === [] && $this->deletedGroups === [] && $this->changedGroups === [];
	}
}
