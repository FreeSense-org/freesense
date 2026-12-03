<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/** How often the system looks for a new release. The values are the `check_interval` setting of the update policy. */
enum UpdateInterval: string {
	case Off = 'off';
	case Daily = 'daily';
	case Weekly = 'weekly';
	case Monthly = 'monthly';

	public function label(): string {
		return match ($this) {
			self::Off => 'Never',
			self::Daily => 'Every day',
			self::Weekly => 'Every week',
			self::Monthly => 'Every month',
		};
	}
}
