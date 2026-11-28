<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use RuntimeException;

/**
 * Counters from the native helper as unsigned decimal text. A value above PHP_INT_MAX arrives from json_decode as a
 * float (exact only to 53 bits); an exact decimal string is also accepted.
 */
final class PfNumber {
	private const string MAX = '18446744073709551615';

	public static function text(mixed $value): string {
		if (is_int($value) && $value >= 0) {
			return (string)$value;
		}
		if (is_float($value) && $value >= 0 && $value <= 1.8446744073709552e19) {
			return $value >= 1.8446744073709552e19 ? self::MAX : sprintf('%.0f', $value);
		}
		if (is_string($value) && preg_match('/\A(?:0|[1-9][0-9]{0,19})\z/D', $value) === 1 && (strlen($value) < 20 || strcmp($value, self::MAX) <= 0)) {
			return $value;
		}
		throw new RuntimeException('Unexpected packet filter counter.');
	}
}
