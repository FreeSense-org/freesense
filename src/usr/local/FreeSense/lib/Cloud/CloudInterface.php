<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Cloud;

/** One network card as the datasource describes it; `device` is set once it is matched to a card of this machine. */
final readonly class CloudInterface {
	/**
	 * @param list<string> $addresses static addresses with their prefix length
	 * @param list<string> $dns name servers
	 */
	public function __construct(public ?string $name, public ?string $mac, public bool $dhcp4 = false, public bool $dhcp6 = false,
		public bool $slaac = false, public array $addresses = [], public ?string $gateway4 = null, public ?string $gateway6 = null,
		public bool $defaultRoute = false, public ?int $mtu = null, public array $dns = [], public ?string $device = null) {}

	public function on(string $device): self {
		return new self($this->name, $this->mac, $this->dhcp4, $this->dhcp6, $this->slaac, $this->addresses, $this->gateway4, $this->gateway6,
			$this->defaultRoute, $this->mtu, $this->dns, $device);
	}

	/** The pinned rule for a machine with one card: it keeps IPv4 by DHCP, so the datasource cannot cut it off. */
	public function asOnlyCard(): self {
		return new self($this->name, $this->mac, true, $this->dhcp6, $this->slaac,
			array_values(array_filter($this->addresses, static fn(string $address): bool => str_contains($address, ':'))), null, $this->gateway6,
			$this->defaultRoute, $this->mtu, $this->dns, $this->device);
	}
}
