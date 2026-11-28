<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Networking;

use FreeSense\System\Sysctl\SysctlKernel;
use RuntimeException;

/**
 * "Suppress ARP messages": two sysctls decide whether the kernel logs ARP replies on the wrong interface and ARP address
 * movements. Both off (0) is suppressed, both on (1) is the kernel default. Used on bridges and shared broadcast domains.
 */
final readonly class ArpLogSuppression implements RuntimeSwitch {
	public const array OIDS = ['net.link.ether.inet.log_arp_wrong_iface', 'net.link.ether.inet.log_arp_movements'];

	public function __construct(private SysctlKernel $kernel) {}

	public function current(): ?bool {
		$values = array_map($this->kernel->read(...), self::OIDS);
		if (in_array(null, $values, true)) {
			return null;
		}
		return match (true) {
			array_all($values, static fn(string $v): bool => SysctlKernel::same($v, '0')) => true,
			array_all($values, static fn(string $v): bool => SysctlKernel::same($v, '1')) => false,
			default => null,
		};
	}

	public function set(bool $on): void {
		$before = array_combine(self::OIDS, array_map($this->kernel->read(...), self::OIDS));
		$wanted = $on ? '0' : '1';
		foreach (self::OIDS as $oid) {
			if (!$this->kernel->write($oid, $wanted)) {
				$this->restore($before);
				throw new RuntimeException('The kernel refused the ARP logging switch.');
			}
		}
		if ($this->current() !== $on) {
			$this->restore($before);
			throw new RuntimeException('The ARP logging switches were not confirmed by the kernel.');
		}
	}

	/** @param array<string,?string> $before */
	private function restore(array $before): void {
		foreach ($before as $oid => $value) {
			if ($value !== null) {
				$this->kernel->write($oid, $value);
			}
		}
	}
}
