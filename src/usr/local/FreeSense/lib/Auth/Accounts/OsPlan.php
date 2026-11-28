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

	public function empty(): bool {
		return $this->deletedUsers === [] && $this->changedUsers === [] && $this->deletedGroups === [] && $this->changedGroups === [];
	}
}
