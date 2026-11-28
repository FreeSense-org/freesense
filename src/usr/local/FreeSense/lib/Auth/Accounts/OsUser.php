<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/**
 * The FreeBSD account a configured user maps to. The hash is the stored password hash; it is handed to pw on its
 * standard input and never appears on a command line, in a log or in a dump.
 */
final readonly class OsUser {
	public function __construct(
		public string $name,
		public string $uid,
		public string $comment,
		public string $shell,
		public string $home,
		public bool $locked,
		public string $hash,
		public string $keys,
		public bool $keepHistory = false,
	) {}

	public function __debugInfo(): array {
		return ['name' => $this->name, 'uid' => $this->uid, 'shell' => $this->shell, 'locked' => $this->locked, 'hash' => '(hidden)'];
	}
}
