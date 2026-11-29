<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use Closure;
use FreeSense\Config\PrivateFile;
use RuntimeException;

/**
 * What was last sent for each client (the 1.2 `.cache` files, kept in one private file beside the configuration):
 * cached IPv4/IPv6 address with its time, the last result and the address signature the watcher compares.
 */
final readonly class UpdateState {
	public const string FILE = 'dynamic-dns.state';

	public function __construct(private string $directory) {}

	/** @return array<string,array<string,mixed>> */
	public function all(): array {
		$file = $this->directory . '/' . self::FILE;
		$data = is_file($file) ? @file_get_contents($file, length: 1048577) : false;
		$value = is_string($data) ? json_decode($data, true) : null;
		return is_array($value) ? array_filter($value, is_array(...)) : [];
	}

	/** @return array<string,mixed> */
	public function get(string $key): array {
		return $this->all()[$key] ?? [];
	}

	/** Change one client's entry under the state lock; a null result removes it. @param Closure(array):?array $change */
	public function change(string $key, Closure $change): void {
		$lock = fopen($this->directory . '/dynamic-dns.lock', 'c');
		if ($lock === false || !flock($lock, LOCK_EX)) throw new RuntimeException('Cannot lock the Dynamic DNS state.');
		try {
			$all = $this->all();
			$next = $change($all[$key] ?? []);
			if ($next === null) unset($all[$key]);
			else $all[$key] = $next;
			PrivateFile::replace($this->directory . '/' . self::FILE, json_encode($all, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE));
		} finally {
			fclose($lock);
		}
	}

	public function remove(string $key): void {
		if (isset($this->all()[$key])) $this->change($key, static fn(): ?array => null);
	}
}
