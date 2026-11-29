<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Validation\InvalidField;

/** Inclusive, ordered host interval on one served interface subnet. */
final readonly class AddressPool {
	private function __construct(public string $from, public string $to) {}

	public static function between(?string $from, ?string $to, string $address, string $prefix): self {
		if ($from === null || $to === null || !IpLiteral::orderedHosts($from, $to)) {
			throw new InvalidField('to', 'A DHCP pool requires ordered start and end addresses.');
		}
		$network = LanAddress::network("$address/$prefix");
		foreach ([$from, $to] as $bound) {
			if (!LanAddress::isHostOnNetwork($bound, $network)) {
				throw new InvalidField('to', 'Each DHCP pool endpoint must be a usable IPv4 host on the interface subnet.');
			}
		}
		$pool = new self($from, $to);
		$pool->exclude($address);
		return $pool;
	}

	public function overlaps(string $from, string $to): bool {
		return ip2long($this->from) <= ip2long($to) && ip2long($from) <= ip2long($this->to);
	}

	public function exclude(string $address, string $field = 'to'): void {
		$value = ip2long($address);
		if ($value >= ip2long($this->from) && $value <= ip2long($this->to)) {
			throw new InvalidField($field, $field === 'address' ? 'Choose an address outside the dynamic DHCP pool.'
				: 'The DHCP pool includes an address reserved for an interface, router or DNS server.');
		}
	}
}
