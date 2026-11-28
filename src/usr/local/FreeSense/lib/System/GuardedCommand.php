<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use RuntimeException;

/** Runs a fixed absolute executable, or reports that it is missing as an exception instead of a PHP warning (pages render off the appliance). */
final readonly class GuardedCommand {
	/** @param list<string> $argv */
	public function __invoke(array $argv): CommandOutput {
		if ($argv === [] || !is_executable($argv[0])) {
			throw new RuntimeException('The system command is not available.');
		}
		return CommandOutput::read($argv);
	}
}
