<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Misc;

use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/** Memory a RAM disk may use: free RAM, and with swap added, as the pinned page's limit (tmpfs data can be swapped). */
final readonly class MemoryBudget {
	public function __construct(private SystemFacts $facts = new SystemInfo()) {}

	/** @return array{ram:int,withSwap:int}|null bytes, or null when the system does not report memory */
	public function available(): ?array {
		try {
			$memory = $this->facts->memory();
		} catch (RuntimeException) {
			return null;
		}
		$page = $memory['pagesize'];
		$free = $memory['pages']['free'] ?? null;
		$swap = $memory['swap']['pages'];
		if (!is_int($free) || $page < 1 || $page > 1048576 || $free < 0 || $swap < 0) return null;
		$ram = $free * $page;
		return ['ram' => $ram, 'withSwap' => $ram + $swap * $page];
	}
}
