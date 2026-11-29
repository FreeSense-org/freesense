<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use FreeSense\System\CommandOutput;
use FreeSense\System\SupervisedDaemon;
use Throwable;

/**
 * Start an update without keeping the web request open: a provider may take two minutes to answer. The detached process is
 * `freesense-dynamic-dns`, which reads the saved configuration itself.
 */
class BackgroundUpdate {
	public const string PROGRAM = '/usr/local/sbin/freesense-dynamic-dns';

	/**
	 * @param list<string> $arguments
	 * @return bool whether the update was started
	 */
	public function start(array $arguments): bool {
		try {
			return CommandOutput::read(SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-f', self::PROGRAM, ...$arguments]), 512)
				->exitCode === 0;
		} catch (Throwable) {
			return false;
		}
	}
}
