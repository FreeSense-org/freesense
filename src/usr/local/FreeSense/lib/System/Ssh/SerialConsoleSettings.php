<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ssh;

use InvalidArgumentException;

/** Serial Communications of Admin Access (enableserial, serialspeed, primaryconsole). */
final readonly class SerialConsoleSettings {
	public const array SPEEDS = ['115200', '57600', '38400', '19200', '14400', '9600'];
	public const array PRIMARY = ['serial', 'video'];

	/**
	 * The line speed of the running serial console: what the loader used for this start (`comconsole_speed`), so a saved
	 * Serial Speed holds after the restart it asks for. 115200 when the loader set none.
	 */
	public static function bootSpeed(string $loader): string {
		return in_array(trim($loader), self::SPEEDS, true) ? trim($loader) : self::SPEEDS[0];
	}

	public function __construct(public bool $enabled, public string $speed = '115200', public string $primary = 'video') {
		if (!in_array($speed, self::SPEEDS, true) || !in_array($primary, self::PRIMARY, true)) {
			throw new InvalidArgumentException('Invalid serial console settings.');
		}
	}
}
