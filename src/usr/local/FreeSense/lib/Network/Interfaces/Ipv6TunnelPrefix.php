<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use InvalidArgumentException;

/**
 * The address arithmetic of the pinned 6rd and 6to4 types (1.2 interface_6rd_configure, interface_6to4_configure,
 * generate_6rd_prefix, interface_track6_6to4_configure). Pure: the WAN IPv4 address is an argument.
 *  - 6rd: the stf address is the 6rd prefix followed by the WAN IPv4 bits from `prefix-6rd-v4plen` on, the border relay is the
 *    6rd prefix followed by all 32 bits of `gateway-6rd`, a tracking LAN gets the delegated bits plus its prefix ID, then `::1`/64.
 *  - 6to4: 2002::/16 followed by the WAN IPv4 address; relay 192.88.99.1 (2002:c058:6301::); a LAN gets its 16-bit prefix ID.
 */
final readonly class Ipv6TunnelPrefix {
	public const string RELAY_6TO4 = '192.88.99.1';

	private function __construct(public string $type, public string $address, public int $prefixLength, public string $relay6,
		public string $relay4, private string $delegatedBits) {}

	public static function sixRd(string $prefix, int $v4PrefixLength, string $borderRelay, string $wanIpv4): self {
		[$network, $length] = array_pad(explode('/', $prefix, 2), 2, '');
		if (filter_var($network, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false || preg_match('/\A(?:[1-9]|[1-5][0-9]|6[0-4])\z/D', $length) !== 1) {
			throw new InvalidArgumentException('6RD Prefix must be a valid IPv6 prefix.');
		}
		if ($v4PrefixLength < 0 || $v4PrefixLength > 32) {
			throw new InvalidArgumentException('Invalid 6RD IPv4 prefix length.');
		}
		self::ipv4($borderRelay);
		$bits = substr(self::bits6($network), 0, (int)$length);
		$delegated = $bits . substr(self::bits4($wanIpv4), $v4PrefixLength);
		if (strlen($delegated) > 64) {
			throw new InvalidArgumentException('The 6RD prefix and the IPv4 bits exceed 64 bits.');
		}
		return new self('6rd', self::fromBits($delegated), (int)$length, self::fromBits($bits . self::bits4($borderRelay)), $borderRelay, $delegated);
	}

	public static function sixToFour(string $wanIpv4): self {
		$bits = substr(self::bits6('2002::'), 0, 16);
		$delegated = $bits . self::bits4($wanIpv4);
		return new self('6to4', self::fromBits($delegated), 16, self::fromBits($bits . self::bits4(self::RELAY_6TO4)), self::RELAY_6TO4, $delegated);
	}

	/** The highest prefix ID a tracking interface can use (2^(64 - delegated bits) - 1; 1.2 calculate_ipv6_delegation_length). */
	public function maxPrefixId(): int {
		$room = 64 - strlen($this->delegatedBits);
		return $room >= 31 ? 0x7fffffff : (1 << $room) - 1;
	}

	/** The /64 router address of a tracking interface: delegated bits, the prefix ID in the remaining bits, then ::1. */
	public function lanAddress(int $prefixId): string {
		$room = 64 - strlen($this->delegatedBits);
		if ($prefixId < 0 || $prefixId > $this->maxPrefixId()) {
			throw new InvalidArgumentException('The IPv6 prefix ID does not fit the tunnel prefix.');
		}
		$id = $room === 0 ? '' : substr(str_pad(decbin($prefixId), 32, '0', STR_PAD_LEFT), 32 - min($room, 32));
		$id = str_pad($id, $room, '0', STR_PAD_LEFT);
		$bits = str_pad($this->delegatedBits . $id, 127, '0') . '1';
		return self::fromBits($bits);
	}

	private static function ipv4(string $address): string {
		if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
			throw new InvalidArgumentException('An IPv4 address is required.');
		}
		return $address;
	}

	private static function bits4(string $address): string {
		return str_pad(decbin(ip2long(self::ipv4($address))), 32, '0', STR_PAD_LEFT);
	}

	private static function bits6(string $address): string {
		$bits = '';
		foreach (str_split(inet_pton($address)) as $byte) {
			$bits .= str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT);
		}
		return $bits;
	}

	private static function fromBits(string $bits): string {
		$bits = str_pad($bits, 128, '0');
		$bytes = '';
		foreach (str_split($bits, 8) as $byte) {
			$bytes .= chr(bindec($byte));
		}
		return inet_ntop($bytes);
	}
}
