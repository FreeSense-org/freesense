<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\System\Native;

/* What the rest of the backend may ask the system. Production uses SystemInfo; tests supply a fake. */
interface SystemFacts {
	/**
	 * One sysctl value: an integer, a string, a list of integers (arrays such as kern.cp_times) or {sec,usec} for a timeval.
	 * Throws when the value is missing, denied or has an unsupported type.
	 * @return int|string|list<int>|array{sec:int,usec:int}
	 */
	public function sysctl(string $name): int|string|array;

	/** Like sysctl(), but null when the value does not exist or is not readable. */
	public function sysctlOrNull(string $name): int|string|array|null;

	/**
	 * Every readable scalar sysctl below a prefix such as dev.em.0 (name => integer, string or list of integers; opaque
	 * values are left out). At most 4096 entries; the same prefixes and denied names as sysctl().
	 * Names may contain a leading % in the last component (dev.em.0.%desc, %driver, %pnpinfo, %location, %parent).
	 * @return array<string,int|string|list<int>>
	 */
	public function sysctlTree(string $prefix): array;

	/** A kernel environment value (smbios.* and efi-version only); throws when it is not set or not allowed. */
	public function kenv(string $name): string;

	/** Like kenv(), but null when the value is not set. */
	public function kenvOrNull(string $name): ?string;

	/** @return array{boot:int,seconds:int} */
	public function uptime(): array;

	/** @return array{one:float,five:float,fifteen:float} */
	public function loadAverage(): array;

	/** @return array{physical:int,pagesize:int,pages:array<string,int>,swap:array{devices:int,pages:int,used:int}} */
	public function memory(): array;

	/** @return list<array<string,mixed>> */
	public function mounts(): array;

	/** @return list<array<string,mixed>> */
	public function interfaces(): array;
}
