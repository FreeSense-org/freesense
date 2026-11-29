<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Runtime;

use Closure;

/** The `logportalauth` lines of /var/log/portalauth.log in the 1.2 text form. Client text cannot forge a line. */
final readonly class PortalLog {
	/** @param ?Closure(string):void $sink */
	public function __construct(private ?Closure $sink = null) {}

	public function session(string $zone, string $user, string $mac, string $ip, string $status, string $message = ''): void {
		$this->line($zone, "$status: " . self::clean($user) . ', ' . self::clean($mac) . ', ' . self::clean($ip)
			. ($message === '' ? '' : ', ' . self::clean($message)));
	}

	public function line(string $zone, string $message): void {
		$text = "Zone: $zone - " . trim((string)preg_replace('/[\x00-\x1F\x7F]+/', ' ', $message));
		if ($this->sink !== null) {
			($this->sink)($text);
			return;
		}
		openlog('logportalauth', LOG_PID, LOG_LOCAL4);
		syslog(LOG_INFO, substr($text, 0, 1024));
		closelog();
	}

	private static function clean(string $value): string {
		return substr(str_replace(',', ' ', (string)preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value)), 0, 253);
	}
}
