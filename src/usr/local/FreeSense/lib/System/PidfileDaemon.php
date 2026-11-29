<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;

/**
 * A daemon that detaches by itself and records its process in a PID file (miniupnpd, bsnmpd), so it keeps logging to the
 * system log. The process is matched by that file and its exact name before it is signalled. The PID file check is below an
 * injectable root and commands go through the injected runner, so tests use a fake host.
 */
final readonly class PidfileDaemon {
	/** @param Closure(list<string>, ?int=): CommandOutput $command */
	public function __construct(public string $binary, public string $pidfile, private Closure $command, private string $root = '') {}

	public function installed(): bool {
		return $this->root !== '' || is_executable($this->binary);
	}

	public function running(): bool {
		clearstatcache(true, $this->root . $this->pidfile);
		return is_file($this->root . $this->pidfile)
			&& ($this->command)(['/bin/pgrep', '-F', $this->pidfile, '-x', basename($this->binary)], 256)->exitCode === 0;
	}

	/** @param list<string> $arguments */
	public function start(array $arguments): void {
		if (($this->command)([$this->binary, ...$arguments], 65536)->exitCode !== 0) {
			throw new StepFailure('The service could not be started with the saved settings.');
		}
		for ($attempt = 0; $attempt < 40; ++$attempt) {
			if ($this->running()) return;
			usleep(50000);
		}
		throw new StepFailure('The service stopped right after it was started. Check the system log.');
	}

	public function stop(): void {
		if (!$this->running()) return;
		($this->command)(['/bin/pkill', '-TERM', '-F', $this->pidfile, '-x', basename($this->binary)], 256);
		for ($attempt = 0; $attempt < 100; ++$attempt) {
			if (!$this->running()) return;
			usleep(50000);
		}
		throw new StepFailure('The running service did not stop.');
	}
}
