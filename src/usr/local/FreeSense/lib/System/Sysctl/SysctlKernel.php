<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\GuardedCommand;
use RuntimeException;

/**
 * The only door to /sbin/sysctl: fixed executable, argument vectors, no shell. The command is injected so tests record the
 * exact argv. Every query reports "cannot ask" (null or false) when the executable is missing, so pages still render off-box.
 */
final readonly class SysctlKernel {
	private const string EXECUTABLE = '/sbin/sysctl';
	private const int BATCH = 40;

	private Closure $command;

	/** @param Closure(list<string>):CommandOutput|null $command the real command is used when none is given */
	public function __construct(?Closure $command = null) {
		$this->command = $command ?? (new GuardedCommand())(...);
	}

	public function read(string $name): ?string {
		$result = $this->run(['-n', $name]);
		return $result !== null && $result->exitCode === 0 ? rtrim($result->stdout, "\r\n") : null;
	}

	/**
	 * One sysctl call per batch of names. Names the kernel does not have are absent from the answer.
	 * @param list<string> $names
	 * @return array<string,string>
	 */
	public function readMany(array $names): array {
		$values = [];
		foreach (array_chunk($names, self::BATCH) as $batch) {
			$result = $this->run($batch);
			foreach (explode("\n", $result?->stdout ?? '') as $line) {
				if (preg_match('/\A([A-Za-z0-9._%-]+): (.*)\z/D', rtrim($line, "\r"), $match) === 1 && in_array($match[1], $batch, true)) {
					$values[$match[1]] = $match[2];
				}
			}
		}
		return $values;
	}

	/** Unknown when the kernel has no such setting, ReadOnly when it cannot be written at run time, null when nobody can answer. */
	public function state(string $name): ?OidState {
		$exists = $this->run(['-N', $name]);
		if ($exists === null) {
			return null;
		}
		if ($exists->exitCode !== 0 || trim($exists->stdout) !== $name) {
			return OidState::Unknown;
		}
		$writable = $this->run(['-W', '-N', $name]);
		return $writable !== null && $writable->exitCode === 0 && trim($writable->stdout) === $name ? OidState::Writable : OidState::ReadOnly;
	}

	public function write(string $name, string $value): bool {
		$result = $this->run([$name . '=' . $value]);
		return $result !== null && $result->exitCode === 0;
	}

	/** The kernel may normalise a value (for example 01 to 1), so compare numbers as numbers. */
	public static function same(string $actual, string $wanted): bool {
		$actual = trim($actual);
		return $actual === $wanted || (preg_match('/\A-?[0-9]+\z/D', $actual) === 1 && preg_match('/\A-?[0-9]+\z/D', $wanted) === 1 && (int)$actual === (int)$wanted);
	}

	/** @param list<string> $arguments */
	private function run(array $arguments): ?CommandOutput {
		try {
			return ($this->command)([self::EXECUTABLE, ...$arguments]);
		} catch (RuntimeException) {
			return null;
		}
	}
}
