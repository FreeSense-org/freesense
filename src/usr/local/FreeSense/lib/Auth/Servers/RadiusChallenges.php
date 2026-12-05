<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use FreeSense\Auth\LoginThrottle;
use FreeSense\Config\PrivateFile;
use RuntimeException;

/**
 * The State of RADIUS Access-Challenges that wait for the user's answer. One entry per client address and user name, kept in a
 * private file for two minutes and used once: a second attempt, a different client or a late answer starts again with the
 * password. The State is opaque server data and never leaves this file except in the next request to the same server.
 */
final readonly class RadiusChallenges {
	public const int LIFETIME = 120;
	private const string FILE = 'radius-challenges.json';
	private const int MAX_ENTRIES = 256;

	public function __construct(private string $directory) {}

	public function put(string $client, string $username, AuthServer $server, string $state, int $now): void {
		$this->locked(function () use ($client, $username, $server, $state, $now): void {
			$entries = $this->live($now);
			$entries[self::key($client, $username, $server)] = ['state' => base64_encode($state), 'expires' => $now + self::LIFETIME];
			uasort($entries, static fn(array $a, array $b): int => $b['expires'] <=> $a['expires']);
			PrivateFile::replace($this->directory . '/' . self::FILE, json_encode(array_slice($entries, 0, self::MAX_ENTRIES, true), JSON_THROW_ON_ERROR) . "\n");
		});
	}

	/** The State waiting for this client and user, removed on the way out. Null when there is none or it has expired. */
	public function take(string $client, string $username, AuthServer $server, int $now): ?string {
		return $this->locked(function () use ($client, $username, $server, $now): ?string {
			$entries = $this->live($now);
			$key = self::key($client, $username, $server);
			$entry = $entries[$key] ?? null;
			if ($entry === null) return null;
			unset($entries[$key]);
			PrivateFile::replace($this->directory . '/' . self::FILE, json_encode($entries, JSON_THROW_ON_ERROR) . "\n");
			$state = base64_decode($entry['state'], true);
			return $state === false || $state === '' ? null : $state;
		});
	}

	private static function key(string $client, string $username, AuthServer $server): string {
		return hash('sha256', "radius-challenge\0" . LoginThrottle::normalize($client) . "\0" . $username . "\0" . ExternalAuthCache::digest($server));
	}

	/** @return array<string,array{state:string,expires:int}> */
	private function live(int $now): array {
		$bytes = PrivateFile::read($this->directory . '/' . self::FILE, 262144);
		$stored = $bytes === null ? [] : json_decode($bytes, true);
		return is_array($stored) ? array_filter($stored, static fn(mixed $entry, int|string $key): bool => is_array($entry)
			&& is_string($entry['state'] ?? null) && is_int($entry['expires'] ?? null) && $entry['expires'] > $now
			&& preg_match('/\A[0-9a-f]{64}\z/', (string)$key) === 1, ARRAY_FILTER_USE_BOTH) : [];
	}

	private function locked(callable $operation): mixed {
		$path = $this->directory . '/radius-challenge.lock';
		$lock = fopen($path, 'ce');
		if ($lock === false || !chmod($path, 0600) || !flock($lock, LOCK_EX)) throw new RuntimeException('Cannot lock the RADIUS challenges.');
		try {
			return $operation();
		} finally {
			fclose($lock);
		}
	}
}
