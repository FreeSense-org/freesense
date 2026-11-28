<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

/** The FreeBSD group a configured local group maps to; a remote group has no OS group. */
final readonly class OsGroup {
	/** @param list<string> $members user names */
	public function __construct(public string $name, public string $gid, public bool $remote, public array $members) {}
}
