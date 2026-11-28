<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/** Who is acting: their name, UID and effective privileges. */
final readonly class PrivilegeHolder {
	public const string ALL_PAGES = 'page-all';

	/** @param list<string> $privileges */
	public function __construct(public string $name, public ?string $uid, public array $privileges) {}

	public function superuser(): bool {
		return $this->uid === '0' || in_array(self::ALL_PAGES, $this->privileges, true);
	}

	/**
	 * @param list<string> $wanted
	 * @return list<string> the privileges the holder does not hold (none for a superuser)
	 */
	public function missing(array $wanted): array {
		if ($this->superuser()) {
			return [];
		}
		$missing = [];
		foreach ($wanted as $privilege) {
			if ($privilege !== '' && !in_array($privilege, $this->privileges, true) && !in_array($privilege, $missing, true)) {
				$missing[] = $privilege;
			}
		}
		return $missing;
	}
}
