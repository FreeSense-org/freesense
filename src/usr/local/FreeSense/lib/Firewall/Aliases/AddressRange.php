<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use FreeSense\Network\IpLiteral;

/**
 * An inclusive address range `first-last` as an operator types it into an alias. PF tables hold networks, so a range is
 * stored as the shortest list of aligned networks that covers exactly its addresses.
 */
final class AddressRange {
	/** Whether the text has the shape of a range; the bounds are checked by cidrs(). */
	public static function looksLike(string $text): bool {
		return preg_match('/\A[0-9a-fA-F:.]+\s*-\s*[0-9a-fA-F:.]+\z/', $text) === 1;
	}

	/**
	 * @return ?list<string> canonical networks and hosts in address order, or null when the text is not a range of two
	 *                       plain addresses of one family with the first not above the last
	 */
	public static function cidrs(string $text): ?array {
		if (!self::looksLike($text)) {
			return null;
		}
		[$first, $last] = array_map(trim(...), explode('-', $text, 2));
		if (!IpLiteral::orderedHosts($first, $last)) {
			return null;
		}
		$start = inet_pton($first);
		$end = inet_pton($last);
		$bits = strlen($start) * 8;
		$result = [];
		while (true) {
			$size = self::trailingZeros($start, $bits);
			while ($size > 0 && strcmp(self::fill($start, $size), $end) > 0) {
				--$size;
			}
			$block = self::fill($start, $size);
			$prefix = $bits - $size;
			$result[] = inet_ntop($start) . ($prefix === $bits ? '' : '/' . $prefix);
			if (strcmp($block, $end) >= 0) {
				return $result;
			}
			$start = self::increment($block);
		}
	}

	private static function trailingZeros(string $packed, int $bits): int {
		$count = 0;
		for ($i = strlen($packed) - 1; $i >= 0; --$i) {
			$byte = ord($packed[$i]);
			if ($byte === 0) {
				$count += 8;
				continue;
			}
			while (($byte & 1) === 0) {
				++$count;
				$byte >>= 1;
			}
			return $count;
		}
		return $bits;
	}

	/** The address with its lowest $size bits set: the last address of the aligned block of that size. */
	private static function fill(string $packed, int $size): string {
		for ($i = strlen($packed) - 1; $i >= 0 && $size > 0; --$i) {
			$take = min(8, $size);
			$packed[$i] = chr(ord($packed[$i]) | ((1 << $take) - 1));
			$size -= $take;
		}
		return $packed;
	}

	private static function increment(string $packed): string {
		for ($i = strlen($packed) - 1; $i >= 0; --$i) {
			$value = (ord($packed[$i]) + 1) & 0xff;
			$packed[$i] = chr($value);
			if ($value !== 0) {
				break;
			}
		}
		return $packed;
	}
}
