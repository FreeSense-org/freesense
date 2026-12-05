<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * Restart or power off the appliance (the pinned Diagnostics > Reboot and Halt System). Console options 5 and 6 and the web
 * pages use the same commands: shutdown with `-r` or `-p`, or `reboot -r` to restart FreeBSD without the firmware.
 */
final readonly class PowerControl {
	public const array MODES = ['normal', 'reroot'];

	private Closure $run;

	/** @param ?Closure(list<string>): CommandOutput $run */
	public function __construct(?Closure $run = null) {
		$this->run = $run ?? static fn(array $argv): CommandOutput => CommandOutput::read($argv, 4096);
	}

	/** Restart now; the browser may lose the connection before it sees the answer, as with the update restart. */
	public function reboot(string $mode = 'normal'): void {
		if (!in_array($mode, self::MODES, true)) {
			throw new InvalidArgumentException('Select a restart mode.');
		}
		$this->request($mode === 'reroot' ? ['/sbin/reboot', '-r'] : ['/sbin/shutdown', '-r', 'now']);
	}

	public function halt(): void {
		$this->request(['/sbin/shutdown', '-p', 'now']);
	}

	private function request(array $argv): void {
		if (($this->run)($argv)->exitCode !== 0) {
			throw new RuntimeException('The power request failed.');
		}
	}
}
