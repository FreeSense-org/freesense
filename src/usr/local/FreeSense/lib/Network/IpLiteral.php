<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network;

/** A literal host or CIDR. Keep the full address width when checking IPv6 host bits. */
final readonly class IpLiteral {
	private function __construct(private string $packed, public ?int $prefix) {}

	public static function parse(string $input): ?self {
		if (strlen($input) > 49) {
			return null;
		}
		[$host, $prefix] = array_pad(explode('/', $input, 2), 2, null);
		if (filter_var($host, FILTER_VALIDATE_IP) === false) {
			return null;
		}
		$packed = inet_pton($host);
		if ($packed === false || ($prefix !== null && (preg_match('/\A(?:0|[1-9][0-9]{0,2})\z/', $prefix) !== 1
			|| (int)$prefix > 8 * strlen($packed)))) {
			return null;
		}
		return new self($packed, $prefix === null ? null : (int)$prefix);
	}

	public function version(): int {
		return strlen($this->packed) === 4 ? 4 : 6;
	}

	/** Accept a literal IPv4 host or an aligned IPv4 network. No lookup or PF expressions. */
	public static function ipv4HostOrNetwork(string $text): ?self {
		$ip = self::parse($text);
		return $ip?->version() === 4 && ($ip->prefix === null || $ip->isNetwork()) ? $ip : null;
	}

	public static function ipv4UnicastSelector(string $text): ?self {
		$ip = self::ipv4HostOrNetwork($text);
		if ($ip === null || !$ip->isIpv4Unicast()) return null;
		foreach (['0.0.0.0/8', '127.0.0.0/8', '224.0.0.0/3'] as $reserved) {
			if ($ip->overlaps(self::parse($reserved))) return null;
		}
		return $ip;
	}

	public function selector(): string {
		$address = inet_ntop($this->packed);
		return $this->prefix === null || $this->prefix === 8 * strlen($this->packed) ? $address : "$address/$this->prefix";
	}

	/** Host and prefix selectors intersect when all bits in their shorter prefix match. */
	public function overlaps(self $other): bool {
		if ($this->version() !== $other->version()) {
			return false;
		}
		$width = 8 * strlen($this->packed);
		$bits = min($this->prefix ?? $width, $other->prefix ?? $width);
		$bytes = intdiv($bits, 8);
		$remaining = $bits % 8;
		return substr($this->packed, 0, $bytes) === substr($other->packed, 0, $bytes)
			&& ($remaining === 0 || ((ord($this->packed[$bytes]) ^ ord($other->packed[$bytes])) >> (8 - $remaining)) === 0);
	}

	public function isIpv4Unicast(): bool {
		$first = ord($this->packed[0]);
		return $this->version() === 4 && $first > 0 && $first !== 127 && $first < 224;
	}

	public function isRoutedIpv6(): bool {
		return $this->version() === 6 && ((ord($this->packed[0]) & 0xe0) === 0x20 || (ord($this->packed[0]) & 0xfe) === 0xfc);
	}

	/** Routed or link-local router address with a usable 64-bit interface identifier. */
	public function isIpv6Gateway(): bool {
		return $this->version() === 6 && $this->prefix === null
			&& ($this->isRoutedIpv6() || substr($this->packed, 0, 8) === hex2bin('fe80000000000000'))
			&& substr($this->packed, 8) !== str_repeat("\0", 8);
	}

	/** IPv4 local network control groups and IPv6 multicast groups with link-local scope. */
	public function isLinkLocalMulticast(): bool {
		if ($this->prefix !== null) {
			return false;
		}
		return $this->version() === 4 ? str_starts_with($this->packed, "\xe0\x00\x00")
			: ord($this->packed[0]) === 0xff && (ord($this->packed[1]) & 0x0f) === 2;
	}

	/** A multicast group that may be bridged between configured links. */
	public function isForwardableMulticast(): bool {
		if ($this->prefix !== null || $this->isLinkLocalMulticast()) {
			return false;
		}
		$first = ord($this->packed[0]);
		if ($this->version() === 4) {
			return ($first & 0xf0) === 0xe0;
		}
		$scope = ord($this->packed[1]) & 0x0f;
		return $first === 0xff && $scope > 2 && $scope < 15;
	}

	public function isRoutedHost64(): bool {
		return $this->prefix === 64 && $this->isRoutedIpv6() && !$this->isNetwork();
	}

	/** An explicit listener address without an interface scope or address-family translation. */
	public function isBindHost(): bool {
		if ($this->prefix !== null) {
			return false;
		}
		$first = ord($this->packed[0]);
		if ($this->version() === 4) {
			return $first > 0 && $first < 224;
		}
		return $this->packed !== str_repeat("\0", 16) && $first !== 0xff
			&& !($first === 0xfe && (ord($this->packed[1]) & 0xc0) === 0x80)
			&& !str_starts_with($this->packed, str_repeat("\0", 10) . "\xff\xff");
	}

	/** Compare network-order bytes to retain all 128 bits of an IPv6 address. */
	public static function orderedHosts(string $start, string $end): bool {
		$from = self::parse($start);
		$to = self::parse($end);
		return $from !== null && $to !== null && $from->prefix === null && $to->prefix === null
			&& $from->version() === $to->version() && strcmp($from->packed, $to->packed) <= 0;
	}

	public function isNetwork(): bool {
		if ($this->prefix === null) {
			return false;
		}
		$byte = intdiv($this->prefix, 8);
		$bits = $this->prefix % 8;
		if ($bits !== 0 && (ord($this->packed[$byte++]) & (255 >> $bits)) !== 0) {
			return false;
		}
		return trim(substr($this->packed, $byte), "\0") === '';
	}
}
