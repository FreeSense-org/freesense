<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

/** One system DNS server: its address, the optional TLS verification name and the optional gateway that carries its traffic. */
final readonly class DnsServerEntry {
	public const string NO_GATEWAY = 'none';

	public function __construct(public string $address, public ?string $hostname = null, public string $gateway = self::NO_GATEWAY) {}

	public function hasGateway(): bool {
		return $this->gateway !== self::NO_GATEWAY;
	}

	public function family(): int {
		return str_contains($this->address, ':') ? 6 : 4;
	}

	public function record(): array {
		return ['address' => $this->address] + ($this->hostname === null ? [] : ['hostname' => $this->hostname]) + ['gateway' => $this->gateway];
	}
}
