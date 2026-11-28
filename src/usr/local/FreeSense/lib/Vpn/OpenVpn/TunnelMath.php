<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use InvalidArgumentException;

/**
 * The address arithmetic of the pinned OpenVPN writer (openvpn_get_interface_ip, openvpn_get_interface_ipv6,
 * openvpn_tunnel_network_fix, gen_subnet_mask, ip_after): pure functions over binary addresses.
 */
final readonly class TunnelMath {
	/** @return array{0:string,1:int} the address and prefix of `address/prefix` */
	public static function split(string $cidr): array {
		$parts = explode('/', trim($cidr), 2);
		if (count($parts) !== 2 || preg_match('/\A(0|[1-9][0-9]{0,2})\z/', $parts[1]) !== 1) {
			throw new InvalidArgumentException('Enter a network as address/prefix.');
		}
		$binary = @inet_pton($parts[0]);
		$prefix = (int)$parts[1];
		if ($binary === false || $prefix > strlen($binary) * 8) {
			throw new InvalidArgumentException('Enter a network as address/prefix.');
		}
		return [$parts[0], $prefix];
	}

	public static function isSubnet(string $value, ?int $family = null): bool {
		try {
			[$address, ] = self::split($value);
		} catch (InvalidArgumentException) {
			return false;
		}
		$length = strlen((string)inet_pton($address));
		return $family === null || ($family === 4 && $length === 4) || ($family === 6 && $length === 16);
	}

	/** The network address of `address/prefix` (openvpn_tunnel_network_fix); text that is not a network is returned trimmed. */
	public static function fix(string $network): string {
		$network = trim($network);
		if (!self::isSubnet($network)) {
			return $network;
		}
		[$address, $prefix] = self::split($network);
		return self::network($address, $prefix) . '/' . $prefix;
	}

	public static function network(string $address, int $prefix): string {
		$binary = (string)inet_pton($address);
		return (string)inet_ntop($binary & self::mask(strlen($binary), $prefix));
	}

	/** Dotted IPv4 netmask of a prefix length. */
	public static function netmask(int $prefix): string {
		if ($prefix < 0 || $prefix > 32) {
			throw new InvalidArgumentException('Invalid IPv4 prefix length.');
		}
		return (string)inet_ntop(self::mask(4, $prefix));
	}

	/** The address $count after $address (wraps like the pinned long arithmetic only within the family width). */
	public static function after(string $address, int $count = 1): string {
		$bytes = array_values(unpack('C*', (string)inet_pton($address)));
		for ($i = count($bytes) - 1; $i >= 0 && $count > 0; --$i) {
			$sum = $bytes[$i] + ($count & 0xff);
			$count >>= 8;
			$bytes[$i] = $sum & 0xff;
			$count += $sum >> 8;
		}
		return (string)inet_ntop(pack('C*', ...$bytes));
	}

	/**
	 * The two IPv4 tunnel endpoints: the first two usable hosts (a /31 starts at the network address).
	 * @return array{0:string,1:string}
	 */
	public static function ipv4Pair(string $address, int $prefix): array {
		$network = self::network($address, $prefix);
		$first = $prefix === 31 ? $network : self::after($network);
		return [$first, self::after($first)];
	}

	/**
	 * The two IPv6 tunnel endpoints of the pinned writer: network + 1 and network + 2 (a /127 starts at the network address).
	 * @return array{0:string,1:string}
	 */
	public static function ipv6Pair(string $address, int $prefix): array {
		$network = self::network($address, $prefix);
		$first = $prefix === 127 ? $network : self::after($network);
		return [$first, self::after($first)];
	}

	/**
	 * The /64 a 6RD interface delegates for a prefix ID (pinned generate_6rd_prefix()): the 6RD prefix bits, then the WAN IPv4
	 * address without its first $v4Length bits, then the prefix ID (read as a decimal number, as the pinned code did), zero filled.
	 */
	public static function sixRdPrefix(string $prefix6rd, string $wanIpv4, int $v4Length, string $prefixId): ?string {
		if (!self::isSubnet($prefix6rd, 6) || filter_var($wanIpv4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || $v4Length < 0 || $v4Length > 32) {
			return null;
		}
		[$address, $length] = self::split($prefix6rd);
		$bits = '';
		foreach (str_split((string)inet_pton($address)) as $byte) {
			$bits .= str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT);
		}
		$bits = substr($bits, 0, $length) . substr(str_pad(decbin((int)ip2long($wanIpv4)), 32, '0', STR_PAD_LEFT), $v4Length);
		$rest = 64 - ($length + (32 - $v4Length));
		if ($rest < 0) {
			return null;
		}
		$bits .= $rest === 0 ? '' : substr(str_pad(decbin((int)$prefixId & 0xffffffff), 32, '0', STR_PAD_LEFT), 32 - min(32, $rest));
		$bits = str_pad(substr($bits, 0, 128), 128, '0');
		$binary = '';
		foreach (str_split($bits, 8) as $byte) {
			$binary .= chr(bindec($byte));
		}
		return (string)inet_ntop($binary);
	}

	private static function mask(int $bytes, int $prefix): string {
		$mask = '';
		for ($i = 0; $i < $bytes; ++$i) {
			$bits = max(0, min(8, $prefix - 8 * $i));
			$mask .= chr($bits === 0 ? 0 : (0xff << (8 - $bits)) & 0xff);
		}
		return $mask;
	}
}
