<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use Closure;
use FreeSense\System\CommandOutput;
use RuntimeException;

/**
 * The pinned rc.newwanip step after a WAN address change, once rules and routes follow the new address: with System > Advanced >
 * Networking "Reset All States" (`ip_change_kill_states`) the whole state table is flushed, otherwise only the states from and to
 * the former address are killed. An unchanged or first observed address does nothing. Fixed `pfctl` argument vectors only.
 */
final readonly class WanAddressStates {
	public const int TIMEOUT = 15;
	public const string NONE = 'none';
	public const string ALL = 'all';
	public const string FORMER = 'former';

	/** @param Closure(list<string>,int):CommandOutput $command */
	public function __construct(private Closure $command = CommandOutput::read(...)) {}

	/**
	 * @return string NONE when nothing was due, ALL or FORMER for what was killed
	 * @throws RuntimeException when pfctl refused (the caller logs it; the next change tries again)
	 */
	public function afterChange(?string $before, string $after, bool $killAll): string {
		if ($before === null || $before === $after) {
			return self::NONE;
		}
		if (filter_var($before, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || filter_var($after, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
			throw new RuntimeException('Expected IPv4 WAN addresses.');
		}
		if ($killAll) {
			$this->pfctl(['-F', 'states']);
			return self::ALL;
		}
		// States created from the former address, then states towards it (pfctl -k host [-k host]).
		$this->pfctl(['-k', $before]);
		$this->pfctl(['-k', '0.0.0.0/0', '-k', $before]);
		return self::FORMER;
	}

	/** The pinned log line for what was done; it names the setting or the former address, nothing else. */
	public static function message(string $action, ?string $before): ?string {
		return match ($action) {
			self::ALL => 'IP Address has changed, killing all states (ip_change_kill_states is set).',
			self::FORMER => 'IP Address has changed, killing states on former IP Address ' . $before . '.',
			default => null,
		};
	}

	/** @param list<string> $arguments */
	private function pfctl(array $arguments): void {
		$result = ($this->command)(['/usr/bin/timeout', '-k', '1', (string)self::TIMEOUT, '/sbin/pfctl', ...$arguments], 4096);
		if ($result->exitCode !== 0) {
			throw new RuntimeException('The firewall state table could not be updated.');
		}
	}
}
