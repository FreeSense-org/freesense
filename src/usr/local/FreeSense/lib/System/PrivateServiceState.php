<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;
use RuntimeException;

final readonly class PrivateServiceState {
	public function __construct(public string $directory) {
		if (!is_dir($directory) && !@mkdir($directory, 0700) && !is_dir($directory)) {
			throw new RuntimeException('Could not create the service state directory.');
		}
		self::requireDirectory($directory);
	}

	public static function absent(string $directory): bool {
		return !file_exists($directory) && !is_link($directory);
	}

	public static function requireDirectory(string $directory): void {
		if (!is_dir($directory) || realpath($directory) !== $directory || fileowner($directory) !== 0 || (fileperms($directory) & 0777) !== 0700) {
			throw new RuntimeException('Service state requires a private root-owned directory.');
		}
	}

	public function exclusive(Closure $operation, bool $wait = true): mixed {
		$lock = fopen($this->directory . '/service.lock', 'ce');
		if ($lock === false) {
			throw new RuntimeException('Could not open the service state lock.');
		}
		try {
			if (!flock($lock, $wait ? LOCK_EX : LOCK_EX | LOCK_NB)) {
				throw new RuntimeException($wait ? 'Could not lock service state.' : 'Another service operation is in progress. Try again.');
			}
			return $operation();
		} finally {
			fclose($lock);
		}
	}
}
