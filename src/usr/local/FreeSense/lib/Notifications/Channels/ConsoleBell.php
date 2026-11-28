<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Channels;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/** Applies the Console Bell setting to the running kernel (`kern.vt.enable_bell`). The boot sequence calls the same method. */
final readonly class ConsoleBell {
	private const string OID = 'kern.vt.enable_bell';

	/** @param Closure(list<string>):CommandOutput $command */
	public function __construct(private Closure $command = CommandOutput::read(...), private SystemFacts $facts = new SystemInfo()) {}

	public function apply(bool $enabled): void {
		$value = $enabled ? '1' : '0';
		$set = ($this->command)(['/sbin/sysctl', self::OID . '=' . $value]);
		$read = $this->facts->sysctlOrNull(self::OID);
		if ($set->exitCode !== 0 || $read === null || (string)$read !== $value) {
			throw new RuntimeException('Could not confirm the console bell setting.');
		}
	}
}
