<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\TwoFactor;

/**
 * One-time recovery codes: random codes of ten base32 characters (50 bits each), shown once and kept as SHA-256
 * digests. Dashes, spaces and letter case do not matter when one is typed.
 */
final class RecoveryCodes {
	private const string ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	/** @return list<string> */
	public function generate(int $count): array {
		$codes = [];
		while (count($codes) < $count) {
			$code = '';
			for ($i = 0; $i < 10; $i++) $code .= self::ALPHABET[random_int(0, 31)];
			$codes[$code] = substr($code, 0, 5) . '-' . substr($code, 5);
		}
		return array_values($codes);
	}

	/** The stored digest of a typed code, or null when it does not have the shape of a recovery code. */
	public function digest(string $typed): ?string {
		$code = strtoupper(str_replace(['-', ' '], '', $typed));
		return preg_match('/\A[A-Z2-7]{10}\z/', $code) === 1 ? hash('sha256', "freesense-recovery\0" . $code) : null;
	}
}
