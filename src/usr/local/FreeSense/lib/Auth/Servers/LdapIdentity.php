<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

/** A directory user that proved the password: the entry name and the names of the groups the pinned rules found. */
final readonly class LdapIdentity {
	/** @param list<string> $groups */
	public function __construct(public string $dn, public array $groups) {}
}
