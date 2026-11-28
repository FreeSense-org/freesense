<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/** Password checks. Bcrypt ignores everything after 72 bytes, so longer secrets are refused rather than silently cut. */
final readonly class PasswordPolicy {
	public const int HASH_LIMIT = 72;

	public function __construct(private int $minLength = 8) {}

	/** @return list<string> */
	public function errors(string $username, string $password): array {
		$errors = [];
		if ($password === $username) {
			$errors[] = 'The password cannot be identical to the username.';
		}
		// PCRE counts characters without the mbstring extension, which the appliance does not ship.
		$length = preg_match_all('/./su', $password);
		if ($length === false) {
			$errors[] = 'The password is not valid UTF-8.';
		} elseif ($length < $this->minLength) {
			$errors[] = sprintf('The password must be at least %d characters long.', $this->minLength);
		}
		if (strlen($password) > self::HASH_LIMIT) {
			$errors[] = 'The password is longer than 72 bytes.';
		}
		if (str_contains($password, "\0")) {
			$errors[] = 'The password contains an invalid character.';
		}
		return $errors;
	}
}
