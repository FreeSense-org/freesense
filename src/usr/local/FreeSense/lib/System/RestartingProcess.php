<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/** A short-lived observer failure must leave an independent supervisor to resume verification. */
final readonly class RestartingProcess {
	private SupervisedDaemon $child;
	private ProcessLookup $lookup;

	public function __construct(private PrivateServiceState $state, private string $title, private string $binary,
		private array $arguments, private ?string $user = null, private ?array $environment = null, ProcessFacts $facts = new SystemInfo()) {
		$this->child = new SupervisedDaemon($state, $binary, $arguments, $user, facts: $facts);
		$this->lookup = new ProcessLookup($facts);
	}

	private function supervisor(): ?int {
		$file = $this->state->directory . '/supervisor.pid';
		clearstatcache(true, $file);
		$stat = @lstat($file);
		if ($stat === false) {
			return null;
		}
		if (($stat['mode'] & 0170022) !== 0100000 || $stat['uid'] !== 0 || $stat['nlink'] !== 1) {
			throw new RuntimeException('Invalid observer supervisor PID record.');
		}
		$process = $this->lookup->holder($file, 'A foreign process holds the router advertisement supervisor record.',
			['real_user' => 'root', 'args' => '/^daemon: ' . preg_quote($this->title, '/') . '(\[|\z)/']);
		return $process === null ? null : $process['pid'];
	}

	public function pid(): ?int {
		return $this->supervisor() === null ? null : $this->child->pid();
	}

	public function supervising(): bool { return $this->supervisor() !== null; }

	public function start(?Closure $ready = null): void {
		if ($this->supervisor() !== null || $this->child->pid() !== null) {
			throw new RuntimeException('An observer already exists.');
		}
		$directory = $this->state->directory;
		$user = $this->user === null ? [] : ['-u', $this->user];
		$launch = CommandOutput::read(SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-f', '-r', '-R', '1', '-t', $this->title, '-P', "$directory/supervisor.pid",
			'-p', "$directory/child.pid", ...$user, $this->binary, ...$this->arguments]), 512, $this->environment);
		for ($i = 0; $launch->exitCode === 0 && $i < 40; ++$i) {
			usleep(50000);
			$pid = $this->pid();
			if ($pid !== null && ($ready === null || $ready($pid))) {
				return;
			}
		}
		throw new RuntimeException('Cannot start the readiness observer.');
	}

	public function stop(int $waitSeconds = 2): void {
		if ($this->supervisor() !== null) {
			CommandOutput::read(['/bin/pkill', '-TERM', '-L', '-F', $this->state->directory . '/supervisor.pid', '-U', 'root',
				'-f', '^daemon: ' . preg_quote($this->title, '/') . '(\[|$)'], 128);
		}
		$this->child->stop($waitSeconds);
		for ($i = 0; $i < 40; ++$i) {
			if ($this->supervisor() === null && $this->child->pid() === null) {
				return;
			}
			usleep(50000);
		}
		throw new RuntimeException('The observer did not stop.');
	}
}
