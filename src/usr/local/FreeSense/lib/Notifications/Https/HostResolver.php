<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Https;

/** Turns a host name into the addresses a connection would use. Tests supply fixed answers. */
interface HostResolver {
	/** @return list<string> IP literals, empty when the name does not resolve */
	public function resolve(string $host): array;
}
