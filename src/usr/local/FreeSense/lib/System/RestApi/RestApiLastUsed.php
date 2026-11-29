<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

use FreeSense\Config\PrivateFile;
use RuntimeException;

/**
 * When and from where each API key was last used (the 1.2 "Last used" column), in a private file beside the configuration, never
 * in config.xml. Recording is best effort and at most once a minute per key and address.
 */
final readonly class RestApiLastUsed {
	private const string FILE = 'rest-api-last-used.json';
	private const int LIMIT = 4096;

	public function __construct(private string $directory) {}

	/** @return array<string,array{time:int,ip:string}> */
	public function read(): array {
		try {
			$bytes = PrivateFile::read($this->directory . '/' . self::FILE, 1048576);
		} catch (RuntimeException) {
			return [];
		}
		$stored = $bytes === null ? [] : json_decode($bytes, true);
		return is_array($stored) ? array_filter($stored, static fn(mixed $use): bool => is_array($use) && is_int($use['time'] ?? null) && is_string($use['ip'] ?? null)) : [];
	}

	public function record(string $id, string $address, int $now): void {
		$uses = $this->read();
		$last = $uses[$id] ?? null;
		if ($last !== null && $last['ip'] === $address && $now - $last['time'] < 60) {
			return;
		}
		$uses[$id] = ['time' => $now, 'ip' => substr($address, 0, 45)];
		uasort($uses, static fn(array $a, array $b): int => $b['time'] <=> $a['time']);
		try {
			PrivateFile::replace($this->directory . '/' . self::FILE, json_encode(array_slice($uses, 0, self::LIMIT, true), JSON_THROW_ON_ERROR) . "\n");
		} catch (RuntimeException) {
			// The column keeps the older value; the request is not affected.
		}
	}
}
