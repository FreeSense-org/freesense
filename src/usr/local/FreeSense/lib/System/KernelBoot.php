<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

final class KernelBoot {
	public static function current(SystemFacts $facts = new SystemInfo()): string {
		$boot = self::identity($facts->sysctlOrNull('kern.boottime'));
		if ($boot === null) {
			throw new RuntimeException('Cannot determine the current FreeBSD kernel boot identity.');
		}
		return $boot;
	}

	/** The `sec.usec` identity of a kern.boottime timeval, or null when it is not one. */
	public static function identity(mixed $timeval): ?string {
		$identity = is_array($timeval) && is_int($timeval['sec'] ?? null) && is_int($timeval['usec'] ?? null) ? $timeval['sec'] . '.' . $timeval['usec'] : null;
		return $identity !== null && self::valid($identity) ? $identity : null;
	}

	public static function valid(mixed $value): bool {
		return is_string($value) && preg_match('/\A[0-9]{1,12}\.[0-9]{1,6}\z/', $value) === 1;
	}
}
