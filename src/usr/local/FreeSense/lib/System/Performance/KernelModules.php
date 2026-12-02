<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Performance;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\GuardedCommand;
use RuntimeException;

/** The only door to kldload/kldstat for this page: fixed executables, argument vectors, and a fixed allow list of modules. */
final readonly class KernelModules {
	private const string LOAD = '/sbin/kldload';
	private const string STAT = '/sbin/kldstat';

	private Closure $command;

	/** @param Closure(list<string>):CommandOutput|null $command the real command is used when none is given */
	public function __construct(?Closure $command = null) {
		$this->command = $command ?? (new GuardedCommand())(...);
	}

	/** True when the kernel has the module, false when not, null when nobody can answer. */
	public function loaded(string $name): ?bool {
		$this->allow($name);
		try {
			return ($this->command)([self::STAT, '-q', '-m', $name])->exitCode === 0
				|| ($this->command)([self::STAT, '-q', '-n', $name])->exitCode === 0;
		} catch (RuntimeException) {
			return null;
		}
	}

	/**
	 * Load a module that is not loaded yet and confirm it.
	 * @return bool whether this call loaded it
	 * @throws RuntimeException when the module could not be loaded
	 */
	public function load(string $name): bool {
		$this->allow($name);
		if ($this->loaded($name) === true) {
			return false;
		}
		try {
			$result = ($this->command)([self::LOAD, $name]);
		} catch (RuntimeException) {
			throw new RuntimeException('The module cannot be loaded here.');
		}
		if ($result->exitCode !== 0 || $this->loaded($name) !== true) {
			throw new RuntimeException('The kernel did not load the module ' . $name . '.');
		}
		return true;
	}

	private function allow(string $name): void {
		if (!in_array($name, HardwareDetector::MODULES, true)) {
			throw new RuntimeException('This module is not managed here.');
		}
	}
}
