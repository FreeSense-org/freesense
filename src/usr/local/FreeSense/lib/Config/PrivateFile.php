<?php
declare(strict_types=1);

/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Atomically commit a private file beside its destination, including the directory sync. */
namespace FreeSense\Config;

use RuntimeException;

final class PrivateFile {
	/** Read an optional root-owned private file beneath its canonical configuration path. */
	public static function read(string $path, int $limit): ?string {
		clearstatcache(true, $path);
		if (!file_exists($path) && !is_link($path)) return null;
		$stat = lstat($path);
		if ($stat === false || realpath($path) !== $path || $stat['uid'] !== 0 || ($stat['mode'] & 0177777) !== 0100600 || $stat['size'] > $limit) {
			throw new RuntimeException('Unsafe private configuration file.');
		}
		$bytes = file_get_contents($path, length:$limit + 1);
		if ($bytes === false || strlen($bytes) > $limit) throw new RuntimeException('Cannot read bounded private configuration file.');
		return $bytes;
	}

	public static function replace(string $path, string $contents): void
	{
		$directory = dirname($path);
		$temp = tempnam($directory, '.config-');
		if ($temp === false) {
			throw new RuntimeException('Cannot create a configuration staging file.');
		}
		try {
			if (realpath(dirname($temp)) !== realpath($directory)) {
				throw new RuntimeException('Could not stage the configuration in its own directory.');
			}
			$file = fopen($temp, 'wb');
			if ($file === false) {
				throw new RuntimeException('Cannot open the configuration staging file.');
			}
			try {
				if (!chmod($temp, 0600) || fwrite($file, $contents) !== strlen($contents)
					|| !fflush($file) || !fsync($file)) {
					throw new RuntimeException('Could not persist the complete configuration.');
				}
			} finally {
				fclose($file);
			}
			if (!rename($temp, $path)) {
				throw new RuntimeException('Could not commit the configuration.');
			}
			// The file sync covers its contents; sync the rename before acknowledging the save.
			$parent = fopen($directory, 'r');
			if ($parent === false) {
				throw new RuntimeException('Configuration replaced; cannot confirm directory durability.');
			}
			try {
				if (!fsync($parent)) {
					throw new RuntimeException('Configuration replaced; cannot confirm directory durability.');
				}
			} finally {
				fclose($parent);
			}
		} finally {
			if (file_exists($temp)) {
				unlink($temp);
			}
		}
	}
}
