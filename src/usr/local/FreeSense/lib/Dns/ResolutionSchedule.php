<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

/** Cron starts each minute. Wait outside owner locks for any shorter confirmed deadlines in this minute. */
final class ResolutionSchedule {
	public static function minute(callable $tick, callable $now = time(...), callable $wait = sleep(...)): void {
		$end = (intdiv($now(), 60) + 1) * 60;
		do {
			$deadline = $tick();
			$time = $now();
			if ($deadline === null || $deadline >= $end || $time >= $end - 1) return;
			$wait(max(1, $deadline - $time));
		} while ($now() < $end);
	}
}
