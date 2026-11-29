<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

/** The bandwidth units of the 1.2 shaper pages and their size in bits per second (1.2 counts in steps of 1024). */
enum ShaperUnits: string {
	case Bit = 'b';
	case Kilobit = 'Kb';
	case Megabit = 'Mb';
	case Gigabit = 'Gb';
	case Percent = '%';

	/** The size of one unit; a percentage is a share of its parent. */
	public function factor(): int {
		return match ($this) { self::Gigabit => 1073741824, self::Megabit => 1048576, self::Kilobit => 1024, self::Bit, self::Percent => 1 };
	}

	public function bits(float $value, float $parent): float {
		return $this === self::Percent ? $value / 100 * $parent : $value * $this->factor();
	}

	/** @return list<string> */
	public static function absolute(): array {
		return ['b', 'Kb', 'Mb', 'Gb'];
	}

	/** @return list<string> */
	public static function all(): array {
		return array_column(self::cases(), 'value');
	}
}
