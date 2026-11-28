<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

/** How serious an event is. It prefixes the message subject and reaches every channel. */
enum Severity: string {
	case Info = 'info';
	case Warning = 'warning';
	case Error = 'error';
	case Critical = 'critical';

	public function label(): string {
		return match ($this) { self::Info => 'Info', self::Warning => 'Warning', self::Error => 'Error', self::Critical => 'Critical' };
	}
}
