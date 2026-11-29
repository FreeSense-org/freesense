<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Voucher;

use InvalidArgumentException;

/**
 * Unsigned 64-bit arithmetic for the short RSA codes of vouchers. PHP integers are signed and turn into floats on overflow,
 * so every sum is carried in 32-bit halves. Values are the two's complement bit pattern of the unsigned number.
 */
final readonly class Modulus64 {
	public function __construct(public int $n) {
		if ($n === 0 || $n === 1) throw new InvalidArgumentException('Invalid voucher key modulus.');
	}

	public static function add(int $a, int $b): int {
		$low = ($a & 0xffffffff) + ($b & 0xffffffff);
		$high = (($a >> 32) & 0xffffffff) + (($b >> 32) & 0xffffffff) + ($low >> 32);
		return (($high & 0xffffffff) << 32) | ($low & 0xffffffff);
	}

	public static function subtract(int $a, int $b): int {
		return self::add($a, self::add(~$b, 1));
	}

	/** Unsigned `a < b`. */
	public static function below(int $a, int $b): bool {
		return ($a ^ PHP_INT_MIN) < ($b ^ PHP_INT_MIN);
	}

	/** (a + b) mod n for a, b already below n. */
	private function sum(int $a, int $b): int {
		$room = self::subtract($this->n, $b);
		return self::below($a, $room) ? self::add($a, $b) : self::subtract($a, $room);
	}

	public function reduce(int $value): int {
		$result = 0;
		for ($bit = 63; $bit >= 0; --$bit) {
			$result = $this->sum($result, $result);
			if (($value >> $bit) & 1) $result = $this->sum($result, 1);
		}
		return $result;
	}

	public function multiply(int $a, int $b): int {
		$a = $this->reduce($a);
		$result = 0;
		for ($bit = 63; $bit >= 0; --$bit) {
			$result = $this->sum($result, $result);
			if (($b >> $bit) & 1) $result = $this->sum($result, $a);
		}
		return $result;
	}

	public function power(int $base, int $exponent): int {
		$base = $this->reduce($base);
		$result = 1;
		for ($bit = 63; $bit >= 0; --$bit) {
			$result = $this->multiply($result, $result);
			if (($exponent >> $bit) & 1) $result = $this->multiply($result, $base);
		}
		return $result;
	}

	/** The number of significant bits. */
	public static function bits(int $value): int {
		for ($bit = 63; $bit >= 0; --$bit) {
			if (($value >> $bit) & 1) return $bit + 1;
		}
		return 0;
	}

	/** Unsigned `value >> shift`. */
	public static function shift(int $value, int $shift): int {
		if ($shift <= 0) return $value;
		return $shift >= 64 ? 0 : (($value >> $shift) & (PHP_INT_MAX >> ($shift - 1)));
	}
}
