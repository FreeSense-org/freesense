<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Network\Diagnostics;

use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/* Read the kernel interface facts once; a single device is the same list narrowed to that name. */
final readonly class SnapshotCollector {
	public function __construct(private SystemFacts $facts = new SystemInfo()) {}

	public function collect(?string $device = null): InterfaceSnapshot {
		if ($device !== null && !self::validDevice($device)) {
			return InterfaceSnapshot::fromRows([]);
		}
		try {
			$rows = $this->facts->interfaces();
		} catch (RuntimeException) {
			return InterfaceSnapshot::fromRows([]);
		}
		if ($device !== null) {
			$rows = array_values(array_filter($rows, static fn(mixed $row): bool => is_array($row) && ($row['name'] ?? null) === $device));
		}
		return InterfaceSnapshot::fromRows($rows);
	}

	public static function validDevice(string $name): bool {
		return (bool)preg_match('/^[a-z0-9_.][a-z0-9_.-]{0,14}$/iD', $name);
	}
}
