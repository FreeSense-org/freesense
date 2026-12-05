<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config;

/**
 * Who changed the configuration and what they did, as the pinned `<revision>` record (`username`, `description`) kept it: the
 * management layer names the author when a command authorizes its transaction, the store records it beside the configuration it
 * writes (config-revision.json) and moves it into the history entry when that configuration is replaced. The configuration itself is
 * not touched, so saving a section again leaves every other section byte for byte unchanged. Pure value rules; the context is
 * per process, as one request makes one change.
 */
final class ChangeAttribution {
	public const int MAX_USER = 96;
	public const int MAX_DESCRIPTION = 160;
	private static ?array $current = null;

	/** The author of this process' changes: `name@address` and what was done. */
	public static function begin(string $user, string $description): void {
		self::$current = self::clean($user, $description);
	}

	/**
	 * The author of a change made on this appliance itself: `login@console` at the physical console, `login@cli` in a shell. The login is
	 * the person behind `sudo` when there is one, else the process' account.
	 */
	public static function beginLocal(string $channel, string $description): void {
		$login = getenv('SUDO_USER');
		if (!is_string($login) || preg_match('/\A[A-Za-z0-9._-]{1,32}\z/', $login) !== 1) {
			$login = function_exists('posix_geteuid') ? (string)(posix_getpwuid(posix_geteuid())['name'] ?? '') : '';
		}
		self::begin(($login !== '' ? $login : 'root') . '@' . $channel, $description);
	}

	/**
	 * Run one action of the physical console or a shell with its author recorded, then restore the author that was set before (so an
	 * action inside another one does not end the outer attribution).
	 * @template T
	 * @param \Closure():T $action
	 * @return T
	 */
	public static function asLocal(string $channel, string $description, \Closure $action): mixed {
		$before = self::$current;
		self::beginLocal($channel, $description);
		try {
			return $action();
		} finally {
			self::$current = $before;
		}
	}

	public static function end(): void {
		self::$current = null;
	}

	/** @return array{user:string,description:string}|null */
	public static function current(): ?array {
		return self::$current;
	}

	/** A command name as the sentence the history shows: `saveLogPolicy` is "Save log policy". */
	public static function sentence(string $command): string {
		$words = strtolower(trim(preg_replace('/(?<!^)[A-Z]/', ' $0', preg_replace('/[^A-Za-z0-9]+/', ' ', $command)) ?? ''));
		return ucfirst($words);
	}

	/** @return array{user:string,description:string} printable single lines of bounded length */
	public static function clean(string $user, string $description): array {
		$line = static function (string $text, int $max): string {
			preg_match('/\A.{0,' . $max . '}/su', trim(preg_replace('/[\p{C}\p{Zl}\p{Zp}]+/u', ' ', $text) ?? ''), $cut);
			return trim($cut[0] ?? '');
		};
		return ['user' => $line($user, self::MAX_USER), 'description' => $line($description, self::MAX_DESCRIPTION)];
	}

	/** Whether a stored value is an attribution this class would write. */
	public static function valid(mixed $note): bool {
		return is_array($note) && array_keys($note) === ['user', 'description'] && is_string($note['user']) && is_string($note['description'])
			&& $note === self::clean($note['user'], $note['description']);
	}
}
