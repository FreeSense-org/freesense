<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

use Closure;
use FreeSense\System\CommandOutput;
use RuntimeException;

/** The running ALTQ queues and their counters (`pfctl -v -s queue`, as Status > Queues of 1.2 read them). */
final readonly class QueueStatistics {
	private const int MAX_BYTES = 1048576;
	private const int MAX_QUEUES = 2048;

	/** @param ?Closure(list<string>):string $run */
	public function __construct(private ?Closure $run = null) {}

	/** @return list<array<string,mixed>> */
	public function read(): array {
		$argv = ['/sbin/pfctl', '-v', '-s', 'queue'];
		if ($this->run !== null) return self::parse(($this->run)($argv));
		if (PHP_OS !== 'FreeBSD') throw new RuntimeException('Queue statistics require FreeBSD.');
		$result = CommandOutput::read($argv, self::MAX_BYTES, ['LC_ALL' => 'C', 'PATH' => '/sbin:/bin']);
		if ($result->exitCode !== 0) throw new RuntimeException('The queue statistics are not available.');
		return self::parse($result->stdout);
	}

	/**
	 * Queues in pfctl order (parents before children). The interface line itself is a row with an empty name.
	 * @return list<array<string,mixed>>
	 */
	public static function parse(string $output): array {
		$rows = [];
		$current = null;
		foreach (explode("\n", $output) as $line) {
			if (preg_match('/\A(altq on (\S+)|queue\s+(\S+) on (\S+))(.*)\z/', rtrim($line), $found) === 1) {
				if (count($rows) >= self::MAX_QUEUES) break;
				$root = str_starts_with($found[1], 'altq');
				$rest = $found[5];
				$current = count($rows);
				$rows[] = ['interface' => $root ? $found[2] : $found[4], 'name' => $root ? '' : $found[3],
					'bandwidth' => preg_match('/\bbandwidth (\S+)/', $rest, $rate) === 1 ? $rate[1] : '',
					'priority' => preg_match('/\bpriority (\d+)/', $rest, $priority) === 1 ? (int)$priority[1] : null,
					'scheduler' => preg_match('/\b(hfsc|cbq|fairq|priq|codelq?)\b/', $rest, $scheduler) === 1 ? $scheduler[1] : '',
					'children' => preg_match('/\{([^}]*)\}/', $rest, $list) === 1
						? array_values(array_filter(array_map(trim(...), explode(',', $list[1])))) : [],
					'packets' => 0, 'bytes' => 0, 'dropped_packets' => 0, 'dropped_bytes' => 0, 'length' => 0, 'limit' => 0,
					'borrows' => null, 'suspends' => null];
				continue;
			}
			if ($current === null) continue;
			if (preg_match('/pkts:\s*(\d+)\s+bytes:\s*(\d+)\s+dropped pkts:\s*(\d+)\s+bytes:\s*(\d+)/', $line, $count) === 1) {
				[, $rows[$current]['packets'], $rows[$current]['bytes'], $rows[$current]['dropped_packets'], $rows[$current]['dropped_bytes']]
					= array_map(intval(...), $count);
			}
			if (preg_match('/qlength:\s*(\d+)\s*\/\s*(\d+)/', $line, $length) === 1) {
				[$rows[$current]['length'], $rows[$current]['limit']] = [(int)$length[1], (int)$length[2]];
			}
			foreach (['borrows', 'suspends'] as $field) {
				if (preg_match("/\b$field:\s*(\d+)/", $line, $value) === 1) $rows[$current][$field] = (int)$value[1];
			}
		}
		return $rows;
	}
}
