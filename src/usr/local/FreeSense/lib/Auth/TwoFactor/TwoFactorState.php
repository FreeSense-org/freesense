<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\TwoFactor;

use Closure;
use FreeSense\Config\PrivateFile;
use RuntimeException;

/**
 * The short-lived two-factor facts that do not belong in config.xml, in the private file two-factor-state.json: the time
 * steps already used (replay), wrong codes per account (a lock after too many) and enrolments waiting for their first code.
 */
final readonly class TwoFactorState {
	public const int FAILURE_WINDOW = 900;
	public const int PENDING = 600;
	private const string FILE = 'two-factor-state.json';
	private const int USED = 16;
	private const int LIMIT = 1048576;

	public function __construct(private string $directory) {}

	public function locked(string $user, int $now): bool {
		return ($this->read()[$user]['lock'] ?? 0) > $now;
	}

	public const int MAX_LOCK = 86400;

	/**
	 * Count a wrong code; $limit of them within FAILURE_WINDOW lock the account's codes for $lock seconds. Each further lock
	 * without an accepted code in between lasts twice as long, up to a day, so that guessing does not stay steady.
	 */
	public function failure(string $user, int $now, int $limit, int $lock): void {
		$this->change($user, static function (array $entry) use ($user, $now, $limit, $lock): array {
			$recent = array_values(array_filter($entry['failed'] ?? [], static fn(int $time): bool => $time > $now - self::FAILURE_WINDOW));
			$recent[] = $now;
			if (count($recent) >= $limit) {
				$entry['rounds'] = min(($entry['rounds'] ?? 0) + 1, 20);
				$entry['lock'] = $now + max($lock, min(self::MAX_LOCK, $lock << ($entry['rounds'] - 1)));
				syslog(LOG_AUTH | LOG_WARNING, 'FreeSense: too many wrong two-factor codes after a correct password, lock ' . $entry['rounds'] . ' for the account '
					. preg_replace('/[^A-Za-z0-9._-]/', '?', $user) . '.');
				$recent = [];
			}
			$entry['failed'] = $recent;
			return $entry;
		});
	}

	/** Take a time step. False when its code was already accepted. */
	public function useStep(string $user, int $step): bool {
		$fresh = false;
		$this->change($user, static function (array $entry) use ($step, &$fresh): array {
			$used = $entry['used'] ?? [];
			$fresh = !in_array($step, $used, true);
			if ($fresh) {
				$used[] = $step;
				unset($entry['failed'], $entry['lock'], $entry['rounds']);
			}
			$entry['used'] = array_slice($used, -self::USED);
			return $entry;
		});
		return $fresh;
	}

	public function pending(string $user, int $now): ?string {
		$entry = $this->read()[$user]['pending'] ?? null;
		return is_array($entry) && ($entry['until'] ?? 0) > $now && is_string($entry['secret'] ?? null) ? $entry['secret'] : null;
	}

	public function hold(string $user, string $secret, int $now): void {
		$this->change($user, static function (array $entry) use ($secret, $now): array {
			$entry['pending'] = ['secret' => $secret, 'until' => $now + self::PENDING];
			return $entry;
		});
	}

	public function release(string $user): void {
		$this->change($user, static function (array $entry): array {
			unset($entry['pending']);
			return $entry;
		});
	}

	public function forget(string $user): void {
		$this->change($user, static fn(array $entry): array => []);
	}

	/** @return array<string,array<string,mixed>> */
	private function read(): array {
		$bytes = PrivateFile::read($this->directory . '/' . self::FILE, self::LIMIT);
		$stored = $bytes === null ? [] : json_decode($bytes, true);
		return is_array($stored) ? array_filter($stored, is_array(...)) : [];
	}

	/** @param Closure(array):array $edit */
	private function change(string $user, Closure $edit): void {
		$path = $this->directory . '/two-factor.lock';
		$lock = fopen($path, 'ce');
		if ($lock === false || !chmod($path, 0600) || !flock($lock, LOCK_EX)) throw new RuntimeException('Cannot lock the two-factor state.');
		try {
			$all = $this->read();
			$entry = $edit($all[$user] ?? []);
			if ($entry === []) unset($all[$user]);
			else $all[$user] = $entry;
			PrivateFile::replace($this->directory . '/' . self::FILE, json_encode((object)$all, JSON_THROW_ON_ERROR) . "\n");
		} finally {
			fclose($lock);
		}
	}
}
