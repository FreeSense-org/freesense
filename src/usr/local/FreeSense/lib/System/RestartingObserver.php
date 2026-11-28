<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

/** An independent supervisor resumes the approved PHP readiness observer after a transient exit. */
final readonly class RestartingObserver {
	private RestartingProcess $process;

	public function __construct(PrivateServiceState $state, string $title, string $program) {
		$this->process = new RestartingProcess($state, $title, realpath('/usr/local/bin/php') ?: '/usr/local/bin/php', [$program, 'watch']);
	}

	public function pid(): ?int { return $this->process->pid(); }
	public function start(): void { $this->process->start(); }
	public function stop(): void { $this->process->stop(); }
}
