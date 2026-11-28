<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use FreeSense\Network\IpLiteral;
use InvalidArgumentException;

/** The live IPv6 prefix one DHCPv6 subnet serves: the router's own address on it and whether it tracks a delegated prefix. */
final readonly class Dhcp6Prefix {
	public string $network;

	public function __construct(public string $role, public string $device, public string $address, public int $length, public bool $tracked) {
		$host = IpLiteral::parse($address);
		if ($host?->version() !== 6 || $host->prefix !== null || !$host->isRoutedIpv6() || $length < 48 || $length > 64) {
			throw new InvalidArgumentException('A DHCPv6 subnet needs a routed IPv6 address and a /48 to /64 prefix.');
		}
		$this->network = self::networkOf($address, $length);
	}

	public static function networkOf(string $address, int $length): string {
		$packed = inet_pton($address);
		$mask = str_repeat("\xff", intdiv($length, 8)) . ($length % 8 ? chr((0xff << (8 - $length % 8)) & 0xff) : '');
		$mask = str_pad($mask, 16, "\0");
		return inet_ntop($packed & $mask) . '/' . $length;
	}

	public function contains(string $address): bool {
		$host = IpLiteral::parse($address);
		return $host?->version() === 6 && $host->prefix === null && IpLiteral::parse($this->network)->overlaps($host);
	}

	/** 1.2 stores tracked ranges and mappings as suffixes with a zero prefix part; the live delegated prefix supplies the upper bits. */
	public function merge(string $suffix): string {
		if (!$this->tracked) {
			return inet_ntop(inet_pton($suffix));
		}
		$prefix = substr(inet_pton($this->address), 0, 8);
		return inet_ntop($prefix . substr(inet_pton($suffix), 8));
	}

	/** Whether a stored address has the form this interface accepts: a suffix (upper 64 bits zero) when tracking, else an on-link host. */
	public static function acceptsStored(string $value, bool $tracked, ?self $live): bool {
		$host = IpLiteral::parse($value);
		if ($host?->version() !== 6 || $host->prefix !== null) {
			return false;
		}
		if ($tracked) {
			return substr(inet_pton($value), 0, 8) === str_repeat("\0", 8);
		}
		return $live === null || $live->contains($value);
	}
}
