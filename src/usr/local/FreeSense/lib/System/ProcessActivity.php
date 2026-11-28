<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;
use RuntimeException;

/** Read every thread of every process once with the pinned `top -baHS 999` options. */
final readonly class ProcessActivity {
	private const int MAX_OUTPUT = 262144;
	private Closure $command;

	public function __construct(?Closure $command = null) {
		$this->command = $command ?? CommandOutput::read(...);
	}

	public function read(ActivityFilter $filter): array {
		$result = ($this->command)(['/usr/bin/timeout', '-k', '1', '10', '/usr/bin/top', '-b', '-a', '-H', '-S', (string)ActivityFilter::ALL_ROWS_LIMIT], self::MAX_OUTPUT);
		if ($result->exitCode !== 0) {
			throw new RuntimeException('top did not complete.');
		}
		$report = TopReport::parse($result->stdout);
		$rows = [];
		$matched = 0;
		foreach ($report['rows'] as $row) {
			if (!$filter->matches($row)) continue;
			++$matched;
			if (count($rows) < $filter->limit) $rows[] = $row;
		}
		return ['summary' => $report['summary'], 'rows' => $rows, 'total' => count($report['rows']), 'matched' => $matched,
			'truncated' => $matched > count($rows),
			'raw' => preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/', '', $result->stdout)];
	}
}
