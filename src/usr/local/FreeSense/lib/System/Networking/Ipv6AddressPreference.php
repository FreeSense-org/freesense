<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Networking;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\GuardedCommand;
use RuntimeException;

/**
 * "Prefer IPv4 over IPv6": the address selection policy table of the resolver. The base system's ip6addrctl rc script holds
 * the two policies; the table row for IPv4-mapped addresses (::ffff:0.0.0.0/96) tells which one is active, 100 for IPv4 first.
 */
final readonly class Ipv6AddressPreference implements RuntimeSwitch {
	private const string SCRIPT = '/etc/rc.d/ip6addrctl';
	private const string SHOW = '/usr/sbin/ip6addrctl';
	public const int IPV4_FIRST_PRECEDENCE = 100;
	public const int IPV6_FIRST_PRECEDENCE = 35;

	private Closure $command;

	/** @param Closure(list<string>):CommandOutput|null $command the real command is used when none is given */
	public function __construct(?Closure $command = null) {
		$this->command = $command ?? (new GuardedCommand())(...);
	}

	public function current(): ?bool {
		try {
			$result = ($this->command)([self::SHOW, 'show']);
		} catch (RuntimeException) {
			return null;
		}
		if ($result->exitCode !== 0 || preg_match('/^::ffff:(?:0\.0\.0\.0|0:0)\/96\s+(\d+)\b/m', $result->stdout, $row) !== 1) {
			return null;
		}
		return match ((int)$row[1]) {
			self::IPV4_FIRST_PRECEDENCE => true,
			self::IPV6_FIRST_PRECEDENCE => false,
			default => null,
		};
	}

	public function set(bool $on): void {
		$before = $this->current();
		if (!$this->run($on)) {
			throw new RuntimeException('The address selection policy could not be changed.');
		}
		if ($this->current() !== $on) {
			if ($before !== null) {
				$this->run($before);
			}
			throw new RuntimeException('The address selection policy was not confirmed.');
		}
	}

	private function run(bool $preferIpv4): bool {
		try {
			return ($this->command)([self::SCRIPT, $preferIpv4 ? 'prefer_ipv4' : 'prefer_ipv6'])->exitCode === 0;
		} catch (RuntimeException) {
			return false;
		}
	}
}
