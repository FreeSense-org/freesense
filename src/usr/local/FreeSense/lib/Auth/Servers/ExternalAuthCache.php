<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use FreeSense\Config\PrivateFile;
use RuntimeException;

/**
 * User Manager > Settings "Auth Refresh Time" (`auth_refresh_time`): a short cache of what an LDAP or RADIUS server answered, to
 * ease the load on the server and its logs as the pinned auth.inc did. An entry is keyed by a hash of the server's refid and the
 * user name and holds only the verdict (accepted with the reported groups, or server unavailable), the server's digest and the
 * time it was written; never a password, a hash of one or a secret. An accepted entry only saves the group lookup: the password is
 * still proved against the server on every sign-in. An unavailable entry lets the sign-in go straight to the Local Database. An
 * entry is fresh for the configured seconds (0 turns the cache off), dies with any change of its server record, and is dropped
 * when the server is saved or deleted. The file is private and bounded.
 */
final readonly class ExternalAuthCache {
	public const string FILE = 'auth-cache.json';
	public const int MAX_ENTRIES = 256;
	public const string ACCEPTED = 'accepted';
	public const string UNAVAILABLE = 'unavailable';
	private const int MAX_BYTES = 262144;

	public function __construct(private string $directory) {}

	/** @return list<string>|null the groups of a fresh accepted answer for this user and server */
	public function groups(AuthServer $server, string $username, int $ttl, int $now): ?array {
		$entry = $this->fresh($server, $username, $ttl, $now);
		return $entry !== null && $entry['verdict'] === self::ACCEPTED ? $entry['groups'] : null;
	}

	/** Whether the server could not be asked for this user within the refresh time. */
	public function unavailable(AuthServer $server, string $username, int $ttl, int $now): bool {
		return ($this->fresh($server, $username, $ttl, $now)['verdict'] ?? null) === self::UNAVAILABLE;
	}

	/** @param list<string> $groups */
	public function remember(AuthServer $server, string $username, string $verdict, array $groups, int $ttl, int $now): void {
		if ($ttl <= 0) {
			return;
		}
		if (!in_array($verdict, [self::ACCEPTED, self::UNAVAILABLE], true)) {
			throw new \InvalidArgumentException('Unknown authentication verdict.');
		}
		$groups = array_slice(array_values(array_unique(array_filter($groups, static fn(mixed $name): bool => is_string($name) && $name !== '' && strlen($name) <= 128))), 0, 64);
		$this->change(function (array $entries) use ($server, $username, $verdict, $groups, $now): array {
			$entries[self::key($server, $username)] = ['server' => self::serverKey($server->refid()), 'digest' => self::digest($server),
				'verdict' => $verdict, 'groups' => $verdict === self::ACCEPTED ? $groups : [], 'at' => $now];
			return $entries;
		});
	}

	/** Drop every entry of a server (saved, deleted or replaced by a high availability sync). */
	public function forgetServer(string $refid): void {
		$server = self::serverKey($refid);
		$this->change(static fn(array $entries): array => array_filter($entries, static fn(array $entry): bool => $entry['server'] !== $server));
	}

	public function clear(): void {
		$this->change(static fn(array $entries): array => []);
	}

	/** The digest of a server record without its secrets: any change of a visible setting makes its entries stale. */
	public static function digest(AuthServer $server): string {
		$values = array_diff_key($server->values, array_flip(AuthServer::SECRETS));
		ksort($values);
		return hash('sha256', "freesense-auth-cache-server-v1\0" . json_encode($values, JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE));
	}

	private static function key(AuthServer $server, string $username): string {
		return hash('sha256', "freesense-auth-cache-v1\0" . $server->refid() . "\0" . $username);
	}

	private static function serverKey(string $refid): string {
		return hash('sha256', "freesense-auth-cache-refid-v1\0" . $refid);
	}

	/** @return array{server:string,digest:string,verdict:string,groups:list<string>,at:int}|null */
	private function fresh(AuthServer $server, string $username, int $ttl, int $now): ?array {
		if ($ttl <= 0) {
			return null;
		}
		try {
			$entry = $this->read()[self::key($server, $username)] ?? null;
		} catch (RuntimeException) {
			return null;
		}
		if ($entry === null || !hash_equals($entry['digest'], self::digest($server)) || $entry['at'] > $now || $now - $entry['at'] >= $ttl) {
			return null;
		}
		return $entry;
	}

	/** @return array<string,array{server:string,digest:string,verdict:string,groups:list<string>,at:int}> */
	private function read(): array {
		$bytes = PrivateFile::read($this->directory . '/' . self::FILE, self::MAX_BYTES);
		$stored = $bytes === null ? [] : json_decode($bytes, true);
		if (!is_array($stored)) {
			return [];
		}
		$valid = static fn(mixed $entry, mixed $key): bool => is_string($key) && preg_match('/\A[0-9a-f]{64}\z/', $key) === 1 && is_array($entry)
			&& array_keys($entry) === ['server', 'digest', 'verdict', 'groups', 'at'] && is_string($entry['server']) && is_string($entry['digest'])
			&& in_array($entry['verdict'], [self::ACCEPTED, self::UNAVAILABLE], true) && is_array($entry['groups']) && array_is_list($entry['groups'])
			&& !array_any($entry['groups'], static fn(mixed $name): bool => !is_string($name)) && is_int($entry['at']);
		return array_filter($stored, $valid, ARRAY_FILTER_USE_BOTH);
	}

	/** @param callable(array):array $edit */
	private function change(callable $edit): void {
		$path = $this->directory . '/auth-cache.lock';
		$lock = fopen($path, 'ce');
		if ($lock === false || !chmod($path, 0600) || !flock($lock, LOCK_EX)) {
			throw new RuntimeException('Cannot lock the authentication cache.');
		}
		try {
			try {
				$entries = $this->read();
			} catch (RuntimeException) {
				$entries = [];
			}
			$entries = $edit($entries);
			// Keep the newest entries only.
			uasort($entries, static fn(array $a, array $b): int => $b['at'] <=> $a['at']);
			PrivateFile::replace($this->directory . '/' . self::FILE, json_encode(array_slice($entries, 0, self::MAX_ENTRIES, true), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE) . "\n");
		} finally {
			fclose($lock);
		}
	}
}
