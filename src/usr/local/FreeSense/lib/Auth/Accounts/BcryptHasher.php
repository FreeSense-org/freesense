<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/** bcrypt through password_hash (cost 12). Also verifies the pinned legacy sha512 crypt hashes so such a user can still sign in or change the password. */
final readonly class BcryptHasher implements PasswordHasher {
	public function __construct(private int $cost = 12) {}

	public function hash(string $password): string {
		return password_hash($password, PASSWORD_BCRYPT, ['cost' => $this->cost]);
	}

	public function verify(string $password, string $hash): bool {
		if ($hash === '' || str_contains($password, "\0")) {
			return false;
		}
		if (str_starts_with($hash, '$2')) {
			return password_verify($password, $hash);
		}
		if (str_starts_with($hash, '$6$')) {
			$computed = crypt($password, $hash);
			return is_string($computed) && strlen($computed) > 13 && hash_equals($hash, $computed);
		}
		return false;
	}
}
