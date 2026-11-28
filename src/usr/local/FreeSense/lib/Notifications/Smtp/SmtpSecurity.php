<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Smtp;

/** Where a mail connection is secured: not at all, upgraded with STARTTLS, or TLS from the first byte. */
enum SmtpSecurity: string {
	case None = 'none';
	case Starttls = 'starttls';
	case Ssl = 'ssl';

	public function defaultPort(): int {
		return match ($this) { self::None => 25, self::Starttls => 587, self::Ssl => 465 };
	}

	public function encrypted(): bool {
		return $this !== self::None;
	}
}
