<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

/** The delivery channels the Notifications page configures. The value is the name the test commands use. */
enum Channel: string {
	case Email = 'email';
	case Telegram = 'telegram';
	case Webhook = 'webhook';

	public function label(): string {
		return match ($this) { self::Email => 'E-Mail', self::Telegram => 'Telegram', self::Webhook => 'Webhook' };
	}
}
