<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

use RuntimeException;

/** Bounded process health published by the unprivileged decoder through its inherited file. */
final class FilterLogHeartbeat {
	public const string DIRECTORY = '/var/run/freesense-filterlog';
	public const array ZERO = ['accepted' => 0, 'malformed' => 0, 'rate_limited' => 0];

	public static function write(mixed $output, bool $ready, array $counts): void {
		$data = json_encode(['pid' => getmypid(), 'ready' => $ready, 'at' => time()] + $counts, JSON_THROW_ON_ERROR);
		if (!flock($output, LOCK_EX)) {
			throw new RuntimeException('Collector heartbeat unavailable.');
		}
		try {
			if (!rewind($output) || fwrite($output, $data) !== strlen($data)
				|| !ftruncate($output, strlen($data)) || !fflush($output)) {
				throw new RuntimeException('Could not update collector heartbeat.');
			}
		} finally {
			flock($output, LOCK_UN);
		}
	}

	public static function read(string $directory = self::DIRECTORY, ?int $expectedPid = null): array {
		$file = $directory . '/heartbeat';
		clearstatcache(true, $file);
		$stat = @lstat($file);
		if ($stat === false) {
			return ['state' => 'stopped'] + self::ZERO;
		}
		$unavailable = ['state' => 'unavailable'] + self::ZERO;
		if (!self::privateFile($stat) || realpath($directory) !== $directory
			|| fileowner($directory) !== 0 || (fileperms($directory) & 0777) !== 0700) {
			return $unavailable;
		}
		$input = @fopen($file, 'rb');
		if ($input === false) {
			return $unavailable;
		}
		try {
			$open = fstat($input);
			if ($open === false || !self::privateFile($open) || $open['ino'] !== $stat['ino']
				|| $open['dev'] !== $stat['dev'] || !flock($input, LOCK_SH | LOCK_NB)) {
				return $unavailable;
			}
			$bytes = fread($input, 1025);
			$data = is_string($bytes) && strlen($bytes) <= 1024 ? json_decode($bytes, true) : null;
			if (!is_array($data) || !is_int($data['at'] ?? null) || !is_int($data['pid'] ?? null)
				|| $data['pid'] <= 0 || !is_bool($data['ready'] ?? null)) {
				return $unavailable;
			}
			$counts = [];
			foreach (self::ZERO as $key => $_) {
				if (!is_int($data[$key] ?? null) || $data[$key] < 0) {
					return $unavailable;
				}
				$counts[$key] = $data[$key];
			}
			$age = time() - $data['at'];
			$ready = $data['ready'] && $age >= 0 && $age <= 5 && ($expectedPid === null || $data['pid'] === $expectedPid);
			return ['state' => $ready ? 'running' : 'unavailable'] + $counts;
		} finally {
			fclose($input);
		}
	}

	public static function privateFile(array $stat): bool {
		return ($stat['mode'] & 0177777) === 0100600 && $stat['uid'] === 0 && $stat['nlink'] === 1;
	}
}
