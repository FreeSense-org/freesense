<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use RuntimeException;

/** Parse one `top -b -a -H -S` screen into its summary lines and per-thread rows. */
final class TopReport {
	private const string HEADER = '/\A\s*PID\s+USERNAME\s+PRI\s+NICE\s+SIZE\s+RES\s+STATE\s+C\s+TIME\s+WCPU\s+COMMAND\s*\z/';
	private const string ROW = '/\A\s*([0-9]{1,10})\s+(\S{1,32})\s+(-?[0-9]{1,4})\s+(\S{1,8})\s+(\S{1,12})\s+(\S{1,12})\s+(\S{1,24})\s+-?[0-9]{1,4}\s+'
		. '(\S{1,12})\s+([0-9]{1,3}(?:\.[0-9]{1,2})?)%\s+(.*?)\s*\z/';
	private const array UNITS = ['B' => 1, 'K' => 1024, 'M' => 1048576, 'G' => 1073741824, 'T' => 1099511627776];

	/** Bytes for a top size such as 0B, 128K or 5382M. Null when the text is not a size. */
	public static function bytes(string $text): ?int {
		return preg_match('/\A([0-9]+(?:\.[0-9]+)?)([BKMGT])\z/', $text, $m) === 1 ? (int)round((float)$m[1] * self::UNITS[$m[2]]) : null;
	}

	public static function parse(string $text): array {
		$lines = explode("\n", str_replace("\r", '', $text));
		$head = null;
		foreach ($lines as $index => $line) {
			if (preg_match(self::HEADER, $line) === 1) {
				$head = $index;
				break;
			}
		}
		if ($head === null) {
			throw new RuntimeException('Unrecognized top output.');
		}
		$summary = self::summary(array_slice($lines, 0, $head));
		$rows = [];
		foreach (array_slice($lines, $head + 1) as $line) {
			if (trim($line) === '') continue;
			if (preg_match(self::ROW, $line, $m) !== 1) {
				throw new RuntimeException('Unrecognized top thread row.');
			}
			$command = preg_replace('/[\x00-\x1f\x7f]/', '', $m[10]);
			if ($command === null || preg_match('//u', $command) !== 1) {
				throw new RuntimeException('Unrecognized top command text.');
			}
			$rows[] = ['pid' => (int)$m[1], 'user' => $m[2], 'priority' => (int)$m[3], 'nice' => $m[4], 'size' => $m[5],
				'sizeBytes' => self::bytes($m[5]), 'resident' => $m[6], 'residentBytes' => self::bytes($m[6]), 'state' => $m[7],
				'time' => $m[8], 'cpu' => (float)$m[9], 'command' => substr($command, 0, 512)];
		}
		return ['summary' => $summary, 'rows' => $rows];
	}

	private static function summary(array $lines): array {
		$summary = ['load' => null, 'uptime' => null, 'threads' => null, 'states' => '', 'cpuIdle' => null, 'cpuDetail' => '', 'memory' => [], 'swap' => []];
		foreach ($lines as $line) {
			if (preg_match('/load averages?:\s*([0-9.]+),?\s+([0-9.]+),?\s+([0-9.]+)(?:\s+up\s+(\S+))?/', $line, $m) === 1) {
				$summary['load'] = [(float)$m[1], (float)$m[2], (float)$m[3]];
				$summary['uptime'] = $m[4] ?? null;
			} elseif (preg_match('/\A\s*([0-9]+)\s+(?:threads?|processes):\s*(.*?)\s*\z/', $line, $m) === 1) {
				$summary['threads'] = (int)$m[1];
				$summary['states'] = (string)preg_replace('/\s+/', ' ', $m[2]);
			} elseif (preg_match('/\ACPU:\s*(.*?)\s*\z/', $line, $m) === 1) {
				$summary['cpuDetail'] = (string)preg_replace('/\s+/', ' ', $m[1]);
				if (preg_match('/([0-9.]+)% idle/', $m[1], $idle) === 1) $summary['cpuIdle'] = (float)$idle[1];
			} elseif (preg_match('/\A(Mem|Swap):\s*(.*?)\s*\z/', $line, $m) === 1) {
				$key = $m[1] === 'Mem' ? 'memory' : 'swap';
				foreach (explode(',', $m[2]) as $part) {
					if (preg_match('/\A\s*([0-9]+(?:\.[0-9]+)?[BKMGT])\s+([A-Za-z]+)/', $part, $item) === 1) {
						$summary[$key][strtolower($item[2])] = self::bytes($item[1]);
					}
				}
			}
		}
		if ($summary['load'] === null) {
			throw new RuntimeException('The top summary has no load average.');
		}
		return $summary;
	}
}
