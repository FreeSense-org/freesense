<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Vpn\Ipsec\IpsecHost;

/** Fixed interface addresses, subnets and name answers for the IPsec writer tests (documentation addresses). */
final class FakeIpsecHost implements IpsecHost {
	public function __construct(
		private array $addresses = ['wan' => ['inet' => '192.0.2.1', 'inet6' => '2001:db8::1'], 'lan' => ['inet' => '192.168.1.1', 'inet6' => '']],
		private array $subnets = ['wan' => ['inet' => '192.0.2.0/24', 'inet6' => '2001:db8::/64'], 'lan' => ['inet' => '192.168.1.0/24', 'inet6' => '']],
		private array $names = ['peer.example.test' => '198.51.100.20'],
		private array $backup = [],
		private array $devices = ['wan' => 'vtnet0', 'lan' => 'vtnet1'],
	) {}

	public function address(string $interface, string $family): string {
		return $this->addresses[$interface][$family] ?? '';
	}

	public function subnet(string $interface, string $family): string {
		return $this->subnets[$interface][$family] ?? '';
	}

	public function resolve(string $host, string $family): string {
		return $this->names[$host] ?? '';
	}

	public function carpBackup(string $interface): bool {
		return in_array($interface, $this->backup, true);
	}

	public function device(string $interface): string {
		return $this->devices[$interface] ?? '';
	}

	public function interfaces(): array {
		return array_keys($this->addresses);
	}
}
