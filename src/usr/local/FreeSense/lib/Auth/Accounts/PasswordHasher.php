<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/** The password hashing boundary: the only place a plaintext password becomes a stored value or is compared with one. */
interface PasswordHasher {
	public function hash(string $password): string;

	public function verify(string $password, string $hash): bool;
}
