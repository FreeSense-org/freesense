<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/**
 * Typed pgrep: find processes by exact name, user, parent or argument pattern, and resolve a locked pidfile to its process.
 * Criteria (all optional, all must match): comm = exact process name, user = effective user name (pgrep -u), real_user = real user name (pgrep -U), ppid = parent pid,
 * args = regular expression (with delimiters) against the arguments joined by spaces, as pgrep -f.
 */
final readonly class ProcessLookup {
	public function __construct(private ProcessFacts $facts = new SystemInfo()) {}

	/** @param array{comm?:string,user?:string,real_user?:string,ppid?:int,args?:string} $criteria */
	public static function matches(array $process, array $criteria): bool {
		if (isset($criteria['comm']) && $process['comm'] !== $criteria['comm']) {
			return false;
		}
		if (isset($criteria['real_user']) && ($process['real_user'] ?? null) !== $criteria['real_user']) {
			return false;
		}
		if (isset($criteria['user']) && $process['user'] !== $criteria['user']) {
			return false;
		}
		if (isset($criteria['ppid']) && $process['ppid'] !== $criteria['ppid']) {
			return false;
		}
		if (isset($criteria['args'])) {
			$args = $process['args'] ?? [];
			$line = $args === [] ? '[' . $process['comm'] . ']' : implode(' ', $args);
			if (preg_match($criteria['args'], $line) !== 1) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Every matching process.
	 * @param array{comm?:string,user?:string,real_user?:string,ppid?:int,args?:string} $criteria
	 * @return list<array<string,mixed>>
	 */
	public function find(array $criteria): array {
		return array_values(array_filter($this->facts->processes(), static fn(array $process): bool => self::matches($process, $criteria)));
	}

	public function process(int $pid): ?array {
		foreach ($this->facts->processes() as $process) {
			if ($process['pid'] === $pid) {
				return $process;
			}
		}
		return null;
	}

	/**
	 * pgrep -L -F: the process named by a pidfile that exists, holds a valid pid and is locked, when it matches the criteria.
	 * @param array{comm?:string,user?:string,real_user?:string,ppid?:int,args?:string} $criteria
	 */
	public function locked(string $pidfile, array $criteria = []): ?array {
		$record = $this->facts->pidfile($pidfile);
		if ($record === null || !$record['locked'] || $record['pid'] < 1) {
			return null;
		}
		$process = $this->process($record['pid']);
		return $process !== null && self::matches($process, $criteria) ? $process : null;
	}

	/**
	 * Like locked(), but a locked pidfile whose process does not match is a foreign holder and throws;
	 * a missing or unlocked pidfile is a stopped service (null).
	 * @param array{comm?:string,user?:string,real_user?:string,ppid?:int,args?:string} $criteria
	 */
	public function holder(string $pidfile, string $foreign, array $criteria = []): ?array {
		$process = $this->locked($pidfile, $criteria);
		if ($process !== null) {
			return $process;
		}
		$record = $this->facts->pidfile($pidfile);
		if ($record === null || !$record['locked']) {
			return null;
		}
		throw new RuntimeException($foreign);
	}
}
