<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** Flush the PF state table and, separately, the source tracking table. Nothing else is ever flushed. */
final readonly class StateReset {
	public const string STATES = 'states';
	public const string SOURCES = 'Sources';
	public const int TIMEOUT = 15;

	public function __construct(private Closure $command = CommandOutput::read(...)) {}

	/**
	 * States go first, then source tracking, as on the pinned page. A flush that fails does not stop the other one.
	 * @return array{states:?bool,sources:?bool} true flushed, false failed, null not requested
	 */
	public function reset(bool $states, bool $sources): array {
		if (!$states && !$sources) throw new InvalidField('statetable','Please select at least one reset option.');
		return ['states'=>$states ? $this->flush(self::STATES) : null,'sources'=>$sources ? $this->flush(self::SOURCES) : null];
	}

	private function flush(string $table): bool {
		try {
			return ($this->command)(['/usr/bin/timeout','-k','1',(string)self::TIMEOUT,'/sbin/pfctl','-F',$table],4096)->exitCode === 0;
		} catch (RuntimeException) {
			return false;
		}
	}
}
