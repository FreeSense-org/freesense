<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use Closure;
use FreeSense\Network\IpLiteral;
use FreeSense\System\CommandOutput;
use InvalidArgumentException;
use RuntimeException;

/** Run the fixed pfctl writes (reads come from the typed PfFacts). A test supplies the closure `fn(list<string> $argv, int $maxBytes): CommandOutput`. */
final readonly class Pfctl {
	public const int MAX_BYTES = 8388608;

	public function __construct(private ?Closure $run = null) {}

	private function run(array $arguments): string {
		$argv = ['/sbin/pfctl', ...$arguments];
		if ($this->run === null && (PHP_OS !== 'FreeBSD' || !is_executable('/sbin/pfctl') || !file_exists('/dev/pf'))) {
			throw new RuntimeException('The native packet filter is unavailable.');
		}
		try {
			$result = $this->run === null
				? CommandOutput::read($argv, self::MAX_BYTES, ['LC_ALL' => 'C', 'PATH' => '/sbin:/bin:/usr/sbin:/usr/bin'])
				: ($this->run)($argv, self::MAX_BYTES);
		} catch (RuntimeException $error) {
			throw new RuntimeException('The native packet filter query failed.', 0, $error);
		}
		if ($result->exitCode !== 0 || strlen($result->stdout) > self::MAX_BYTES || str_contains($result->stdout, "\0")) {
			throw new RuntimeException('The native packet filter query failed.');
		}
		return $result->stdout;
	}

	/** Kill the states whose route-to or reply-to gateway is this literal address, in both directions (`pfctl -M -k gateway -k`). */
	public function killGatewayStates(string $gateway): void {
		$ip = IpLiteral::parse($gateway);
		if ($ip === null || $ip->prefix !== null || str_contains($gateway, '%')) {
			throw new InvalidArgumentException('Use a literal gateway address.');
		}
		$this->run(['-M', '-k', 'gateway', '-k', $gateway]);
	}

	/**
	 * End the states of one address or aligned network. Without a destination both directions are ended (states from and to
	 * the address); with one, the states from the source to the destination and the ones back. Literal addresses only.
	 */
	public function killStates(string $source, ?string $destination = null): void {
		$ips = [];
		foreach (array_filter([$source, $destination], static fn(?string $address): bool => $address !== null) as $address) {
			$ip = IpLiteral::parse($address);
			if ($ip === null || str_contains($address, '%') || ($ip->prefix !== null && !$ip->isNetwork())) {
				throw new InvalidArgumentException('Use a literal IP address or network.');
			}
			$ips[] = $ip;
		}
		if ($destination !== null && $ips[0]->version() !== $ips[1]->version()) {
			throw new InvalidArgumentException('The source and the destination must use the same IP version.');
		}
		if ($destination === null) {
			$any = $ips[0]->version() === 4 ? '0.0.0.0/0' : '::/0';
			$this->run(['-k', $source]);
			$this->run(['-k', $any, '-k', $source]);
			return;
		}
		$this->run(['-k', $source, '-k', $destination]);
		$this->run(['-k', $destination, '-k', $source]);
	}

	/** Flush the whole state table (`pfctl -F states`), as the pinned "Flush all states on gateway failure" did. */
	public function flushStates(): void {
		$this->run(['-F', 'states']);
	}

	/** Forget the source tracking entries from one address to another. Both must be literal addresses. */
	public function removeSourceTracking(string $source, string $destination): void {
		foreach ([$source, $destination] as $address) {
			$ip = IpLiteral::parse($address);
			if ($ip === null || $ip->prefix !== null) {
				throw new InvalidArgumentException('Use a literal IP address.');
			}
		}
		$this->run(['-K', $source, '-K', $destination]);
	}
}
