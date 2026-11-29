<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\WakeOnLan;

use InvalidArgumentException;

/** A Wake-on-LAN "magic packet": six 0xFF bytes and the MAC address sixteen times, sent as a UDP broadcast. */
final class MagicPacket {
	/** The destination port the 1.2 `wol` program used. */
	public const int PORT = 40000;

	public static function payload(string $mac): string {
		if (preg_match('/\A(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\z/i', $mac) !== 1) {
			throw new InvalidArgumentException('A valid MAC address must be specified.');
		}
		return str_repeat("\xff", 6) . str_repeat((string)hex2bin(str_replace(':', '', $mac)), 16);
	}

	/** The directed broadcast address of an IPv4 subnet. */
	public static function broadcast(string $address, int $prefix): string {
		$long = ip2long($address);
		if ($long === false || $prefix < 0 || $prefix > 32) {
			throw new InvalidArgumentException('The interface has no usable IPv4 subnet.');
		}
		$host = $prefix === 32 ? 0 : (0xFFFFFFFF >> $prefix);
		return long2ip($long | $host);
	}
}
