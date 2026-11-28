<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/** User and group name rules shared by every entry point. */
final readonly class AccountNameRules {
	public const int USER_MAX = 32;
	public const int LOCAL_GROUP_MAX = 16;
	public const int REMOTE_GROUP_MAX = 64;

	public function userNameError(string $name): ?string {
		if ($name === '') {
			return 'Enter a user name.';
		}
		if (strlen($name) > self::USER_MAX) {
			return 'The user name is longer than 32 characters.';
		}
		if (preg_match('/[^a-zA-Z0-9._-]/', $name) === 1) {
			return 'The user name contains invalid characters.';
		}
		if ($name[0] === '-') {
			return 'The user name cannot start with a hyphen.';
		}
		return null;
	}

	/** @param string $scope local, system or remote */
	public function groupNameError(string $name, string $scope): ?string {
		if (!in_array($scope, ['local', 'system', 'remote'], true)) {
			return 'The group scope must be local or remote.';
		}
		if ($name === '') {
			return 'Enter a group name.';
		}
		if ($scope === 'remote') {
			if (strlen($name) > self::REMOTE_GROUP_MAX) {
				return 'The group name is longer than 64 characters.';
			}
			return preg_match('/[^a-zA-Z0-9.\- _]/', $name) === 1 ? 'The group name contains invalid characters.' : null;
		}
		if (strlen($name) > self::LOCAL_GROUP_MAX) {
			return 'The group name is longer than 16 characters.';
		}
		if (preg_match('/[^a-zA-Z0-9._-]/', $name) === 1 || $name[0] === '-') {
			return 'The group name contains invalid characters.';
		}
		return null;
	}
}
