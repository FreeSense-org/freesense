<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications\Https;

/**
 * Decides whether an outbound HTTPS delivery may connect to an address. Loopback, link-local, private, shared and
 * unique-local space is refused unless the operator allowed private targets; addresses that are never a valid
 * destination (unspecified, multicast, reserved) are refused always. Pure: it only looks at the address bits.
 */
final readonly class TargetPolicy {
	/** Private and local space: refused unless allowed. */
	private const array LOCAL_V4 = ['10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
		'192.168.0.0/16', '198.18.0.0/15'];
	/** Never a destination. */
	private const array NEVER_V4 = ['0.0.0.0/8', '224.0.0.0/4', '240.0.0.0/4'];
	private const array LOCAL_V6 = ['::1/128', 'fe80::/10', 'fec0::/10', 'fc00::/7'];
	private const array NEVER_V6 = ['::/128', 'ff00::/8'];

	/** @return bool true when a connection to this IP literal must be refused */
	public static function refuses(string $address, bool $allowPrivate): bool {
		$bytes = inet_pton(trim($address, '[]'));
		if ($bytes === false) {
			return true;
		}
		if (strlen($bytes) === 16) {
			// IPv4-mapped (::ffff:a.b.c.d) and NAT64 (64:ff9b::a.b.c.d) addresses are judged by the IPv4 address inside.
			if (str_starts_with($bytes, str_repeat("\0", 10) . "\xff\xff") || str_starts_with($bytes, "\x00\x64\xff\x9b" . str_repeat("\0", 8))) {
				return self::refuses(inet_ntop(substr($bytes, 12)), $allowPrivate);
			}
			return self::within($bytes, self::NEVER_V6) || (!$allowPrivate && self::within($bytes, self::LOCAL_V6));
		}
		return self::within($bytes, self::NEVER_V4) || (!$allowPrivate && self::within($bytes, self::LOCAL_V4));
	}

	private static function within(string $bytes, array $networks): bool {
		foreach ($networks as $network) {
			[$base, $length] = explode('/', $network);
			$prefix = inet_pton($base);
			$whole = intdiv((int)$length, 8);
			$rest = (int)$length % 8;
			if (strlen($prefix) !== strlen($bytes) || substr($bytes, 0, $whole) !== substr($prefix, 0, $whole)) {
				continue;
			}
			if ($rest === 0 || ((ord($bytes[$whole]) ^ ord($prefix[$whole])) >> (8 - $rest)) === 0) {
				return true;
			}
		}
		return false;
	}
}
