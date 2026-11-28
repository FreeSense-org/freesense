<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use RuntimeException;

/** Replace a small text file beside its destination with the given mode, syncing both the file and its directory. */
final readonly class AtomicTextFile {
	public function write(string $path, string $contents, int $mode = 0644): void {
		$directory = dirname($path);
		if (!is_dir($directory) && !@mkdir($directory, 0755, true) && !is_dir($directory)) {
			throw new RuntimeException('Cannot create the directory of a managed system file.');
		}
		$temp = tempnam($directory, '.fs-');
		if ($temp === false) throw new RuntimeException('Cannot stage a managed system file.');
		try {
			$file = fopen($temp, 'wb');
			if ($file === false) throw new RuntimeException('Cannot open the staging file.');
			try {
				if (!chmod($temp, $mode) || fwrite($file, $contents) !== strlen($contents) || !fflush($file) || !fsync($file)) {
					throw new RuntimeException('Could not write the complete system file.');
				}
			} finally {
				fclose($file);
			}
			if (!rename($temp, $path)) throw new RuntimeException('Could not replace the system file.');
			$parent = fopen($directory, 'r');
			if ($parent !== false) {
				try { fsync($parent); } finally { fclose($parent); }
			}
		} finally {
			if (file_exists($temp)) unlink($temp);
		}
	}

	public function read(string $path, int $limit = 65536): ?string {
		clearstatcache(true, $path);
		if (!is_file($path)) return null;
		$bytes = file_get_contents($path, length: $limit + 1);
		return is_string($bytes) && strlen($bytes) <= $limit ? $bytes : null;
	}
}
