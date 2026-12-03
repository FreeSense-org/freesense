<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use DateTimeImmutable;
use DateTimeZone;

/** The one timestamp form of the update documents: `2026-12-03T20:30:00Z`, UTC, seconds, no fraction. */
final readonly class UpdateTime {
	public const string FORMAT = 'Y-m-d\TH:i:s\Z';

	/** Unix time of a timestamp, or null when it is not exactly that form. */
	public static function parse(mixed $value): ?int {
		if (!is_string($value)) {
			return null;
		}
		$time = DateTimeImmutable::createFromFormat('!' . self::FORMAT, $value, new DateTimeZone('UTC'));
		return $time !== false && $time->format(self::FORMAT) === $value ? $time->getTimestamp() : null;
	}

	public static function format(int $unix): string {
		return gmdate(self::FORMAT, $unix);
	}
}
