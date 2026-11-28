<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\System;

use RuntimeException;

/* Capture stdout and exit status separately. Callers provide an absolute executable and individual arguments. */
final readonly class CommandOutput {
	public function __construct(public int $exitCode, public string $stdout) {}

	public static function read(array $argv, ?int $maxBytes = null, ?array $environment = null): self {
		if ($maxBytes !== null && ($maxBytes < 0 || $maxBytes === PHP_INT_MAX)) {
			throw new \InvalidArgumentException('Invalid system query output limit.');
		}
		if (!isset($argv[0]) || !is_executable($argv[0])) {
			throw new RuntimeException('Cannot start system query.');
		}
		$process = proc_open($argv, [
			0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w'],
		], $pipes, null, $environment);
		if ($process === false) {
			throw new RuntimeException('Cannot start system query.');
		}
		try {
			$output = stream_get_contents($pipes[1], $maxBytes === null ? null : $maxBytes + 1);
			if ($output === false) {
				throw new RuntimeException('Cannot read system query output.');
			}
			if ($maxBytes !== null && strlen($output) > $maxBytes) {
				throw new RuntimeException('System query output exceeded its limit.');
			}
		} finally {
			fclose($pipes[1]);
			$code = proc_close($process);
		}
		return new self($code, $output);
	}
}
