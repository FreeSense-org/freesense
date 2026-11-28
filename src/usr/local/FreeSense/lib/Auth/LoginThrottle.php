<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use FreeSense\Config\PrivateFile;
use RuntimeException;

/**
 * Login Protection for password sign-in: failures per client address within a detection window, a block time and a
 * pass list. Settings (login-protection.json) and counters (login-attempts.json) are private files in the
 * configuration directory, replaced atomically under their own lock. The counters hold at most MAX_CLIENTS clients.
 */
final readonly class LoginThrottle {
	public const int THRESHOLD = 30;
	public const int BLOCK = 120;
	public const int WINDOW = 1800;
	public const int MAX_CLIENTS = 512;
	public const int MAX_PASS = 64;
	private const string SETTINGS = 'login-protection.json';
	private const string STATE = 'login-attempts.json';
	private const int LIMIT = 1048576;

	public function __construct(private string $directory) {}

	/** @return array{threshold:int,block:int,window:int,pass:list<string>} */
	public function settings(): array {
		$settings = ['threshold' => self::THRESHOLD, 'block' => self::BLOCK, 'window' => self::WINDOW, 'pass' => []];
		$bytes = PrivateFile::read($this->directory . '/' . self::SETTINGS, 65536);
		$stored = $bytes === null ? null : json_decode($bytes, true);
		if (!is_array($stored)) return $settings;
		foreach (['threshold' => [1, 100], 'block' => [1, 86400], 'window' => [1, 86400]] as $name => [$low, $high]) {
			if (isset($stored[$name]) && is_int($stored[$name]) && $stored[$name] >= $low && $stored[$name] <= $high) $settings[$name] = $stored[$name];
		}
		if (isset($stored['pass']) && is_array($stored['pass'])) {
			$settings['pass'] = array_slice(array_values(array_filter($stored['pass'], self::validPass(...))), 0, self::MAX_PASS);
		}
		return $settings;
	}

	/** An address or an address with a prefix length. */
	public static function validPass(mixed $entry): bool {
		if (!is_string($entry) || strlen($entry) > 49) return false;
		[$address, $length] = array_pad(explode('/', $entry, 2), 2, null);
		if (!filter_var($address, FILTER_VALIDATE_IP)) return false;
		$packed = inet_pton($address);
		return $packed !== false && ($length === null
			|| (preg_match('/\A(?:0|[1-9][0-9]{0,2})\z/', $length) === 1 && (int)$length <= strlen($packed) * 8));
	}

	public static function normalize(string $client): string {
		$packed = filter_var($client, FILTER_VALIDATE_IP) ? inet_pton($client) : false;
		return $packed === false ? 'unknown' : (string)inet_ntop($packed);
	}

	public static function passes(string $client, array $pass): bool {
		$packed = filter_var($client, FILTER_VALIDATE_IP) ? inet_pton($client) : false;
		if ($packed === false) return false;
		foreach ($pass as $entry) {
			[$address, $length] = array_pad(explode('/', $entry, 2), 2, null);
			$network = inet_pton($address);
			if ($network === false || strlen($network) !== strlen($packed)) continue;
			$bits = $length === null ? strlen($packed) * 8 : (int)$length;
			$whole = intdiv($bits, 8);
			if (substr($packed, 0, $whole) !== substr($network, 0, $whole)) continue;
			if ($bits % 8 === 0) return true;
			$mask = (0xFF << (8 - $bits % 8)) & 0xFF;
			if ((ord($packed[$whole]) & $mask) === (ord($network[$whole]) & $mask)) return true;
		}
		return false;
	}

	/** Seconds left on an active block; zero when the client may try. */
	public function blockedFor(string $client, int $now): int {
		$client = self::normalize($client);
		if (self::passes($client, $this->settings()['pass'])) return 0;
		$entry = $this->state()['clients'][$client] ?? null;
		return $entry !== null && $entry['b'] > $now ? $entry['b'] - $now : 0;
	}

	/** Count a failure. Returns the block time the failure started, or zero. */
	public function failure(string $client, int $now): int {
		$client = self::normalize($client);
		$settings = $this->settings();
		if (self::passes($client, $settings['pass'])) return 0;
		return $this->locked(function () use ($client, $now, $settings): int {
			$state = $this->state();
			$entry = $state['clients'][$client] ?? ['n' => 0, 's' => $now, 'b' => 0];
			if ($entry['b'] > $now) return $entry['b'] - $now;
			if ($entry['b'] !== 0 || $entry['s'] + $settings['window'] <= $now) $entry = ['n' => 0, 's' => $now, 'b' => 0];
			$entry['n']++;
			$blocked = 0;
			if ($entry['n'] >= $settings['threshold']) {
				$entry['b'] = $now + $settings['block'];
				$blocked = $settings['block'];
			}
			$state['clients'][$client] = $entry;
			$this->save($state, $now, $settings['window']);
			return $blocked;
		});
	}

	public function success(string $client, int $now): void {
		$client = self::normalize($client);
		$window = $this->settings()['window'];
		$this->locked(function () use ($client, $now, $window): void {
			$state = $this->state();
			if (!isset($state['clients'][$client])) return;
			unset($state['clients'][$client]);
			$this->save($state, $now, $window);
		});
	}

	/** @return array{clients:array<string,array{n:int,s:int,b:int}>} */
	private function state(): array {
		$bytes = PrivateFile::read($this->directory . '/' . self::STATE, self::LIMIT);
		$stored = $bytes === null ? null : json_decode($bytes, true);
		$clients = [];
		foreach (is_array($stored['clients'] ?? null) ? $stored['clients'] : [] as $client => $entry) {
			if (is_string($client) && is_array($entry) && is_int($entry['n'] ?? null) && is_int($entry['s'] ?? null) && is_int($entry['b'] ?? null)) {
				$clients[$client] = ['n' => $entry['n'], 's' => $entry['s'], 'b' => $entry['b']];
			}
		}
		return ['clients' => $clients];
	}

	private function save(array $state, int $now, int $window): void {
		$clients = array_filter($state['clients'], static fn(array $entry): bool => $entry['b'] > $now || ($entry['b'] === 0 && $entry['s'] + $window > $now));
		uasort($clients, static fn(array $a, array $b): int => $b['s'] <=> $a['s']);
		$clients = array_slice($clients, 0, self::MAX_CLIENTS, true);
		PrivateFile::replace($this->directory . '/' . self::STATE, json_encode(['clients' => $clients], JSON_THROW_ON_ERROR) . "\n");
	}

	private function locked(callable $operation): mixed {
		$path = $this->directory . '/login.lock';
		$lock = fopen($path, 'ce');
		if ($lock === false || !chmod($path, 0600) || !flock($lock, LOCK_EX)) throw new RuntimeException('Cannot lock the login counters.');
		try {
			return $operation();
		} finally {
			fclose($lock);
		}
	}
}
