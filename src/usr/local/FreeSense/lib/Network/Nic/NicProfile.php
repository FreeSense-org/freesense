<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** A named offload policy; every adapter inherits it unless it overrides a setting. */
enum NicProfile: string {
	case Firewall = 'firewall';
	case Throughput = 'throughput';
	case Latency = 'latency';
	case Capture = 'capture';

	/** Unknown or empty names resolve to the firewall profile, as the pinned resolver does. */
	public static function fromName(mixed $name): self {
		return is_string($name) ? (self::tryFrom($name) ?? self::Firewall) : self::Firewall;
	}

	public function label(): string {
		return match ($this) {
			self::Firewall => 'Firewall Balanced',
			self::Throughput => 'Maximum Throughput',
			self::Latency => 'Low Latency',
			self::Capture => 'Packet Capture',
		};
	}

	/** Stable key for the help text the editor presents. */
	public function helpKey(): string {
		return 'nic.profile.' . $this->value;
	}

	/**
	 * Inline IPsec offload is experimental: no profile turns it on.
	 * @return array<string,string> setting => on|off
	 */
	public function offloads(): array {
		return match ($this) {
			self::Firewall, self::Latency => ['checksum' => 'on', 'tso' => 'off', 'lro' => 'off', 'vlan' => 'on', 'wol' => 'off', 'ipsec' => 'off'],
			self::Throughput => ['checksum' => 'on', 'tso' => 'on', 'lro' => 'on', 'vlan' => 'on', 'wol' => 'off', 'ipsec' => 'off'],
			self::Capture => ['checksum' => 'off', 'tso' => 'off', 'lro' => 'off', 'vlan' => 'off', 'wol' => 'off', 'ipsec' => 'off'],
		};
	}
}
