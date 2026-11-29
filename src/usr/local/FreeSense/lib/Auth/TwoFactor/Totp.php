<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\TwoFactor;

use InvalidArgumentException;

/**
 * Time-based one-time passwords (RFC 6238 over the RFC 4226 truncation) and the base32 secret text of authenticator apps.
 * Pure: the caller supplies the time. Enrolled accounts use SHA-1, six digits and 30 seconds, which every authenticator
 * app and the PAM module of the SSH login understand; the other parameters exist for the RFC test vectors.
 */
final class Totp {
	public const int STEP = 30;
	public const int DIGITS = 6;
	public const int SECRET_BYTES = 20;
	private const string ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	public function newSecret(): string {
		return self::base32(random_bytes(self::SECRET_BYTES));
	}

	public static function base32(string $bytes): string {
		$bits = '';
		foreach ($bytes === '' ? [] : str_split($bytes) as $byte) $bits .= str_pad(decbin(ord($byte)), 8, '0', STR_PAD_LEFT);
		$text = '';
		foreach ($bits === '' ? [] : str_split($bits, 5) as $group) $text .= self::ALPHABET[(int)bindec(str_pad($group, 5, '0'))];
		return $text;
	}

	public static function decode(string $secret): string {
		if (preg_match('/\A[A-Z2-7]{16,128}\z/', $secret) !== 1) throw new InvalidArgumentException('Invalid two-factor secret.');
		$bits = '';
		foreach (str_split($secret) as $letter) $bits .= str_pad(decbin((int)strpos(self::ALPHABET, $letter)), 5, '0', STR_PAD_LEFT);
		$bytes = '';
		foreach (str_split(substr($bits, 0, intdiv(strlen($bits), 8) * 8), 8) as $byte) $bytes .= chr((int)bindec($byte));
		return $bytes;
	}

	/** The code of one time step. $key is the binary secret. */
	public function code(string $key, int $counter, string $algorithm = 'sha1', int $digits = self::DIGITS): string {
		$hash = hash_hmac($algorithm, pack('J', $counter), $key, true);
		$offset = ord($hash[strlen($hash) - 1]) & 0x0f;
		$value = unpack('N', substr($hash, $offset, 4))[1] & 0x7fffffff;
		return str_pad((string)($value % 10 ** $digits), $digits, '0', STR_PAD_LEFT);
	}

	/** The time step the code belongs to, at most $window steps from $now, or null. Every step of the window is compared. */
	public function match(string $secret, string $code, int $now, int $window = 1): ?int {
		if (preg_match('/\A[0-9]{6}\z/', $code) !== 1) return null;
		$key = self::decode($secret);
		$current = intdiv($now, self::STEP);
		$found = null;
		for ($counter = $current - $window; $counter <= $current + $window; $counter++) {
			if ($counter >= 0 && hash_equals($this->code($key, $counter), $code)) $found = $counter;
		}
		return $found;
	}

	/** The otpauth URI an authenticator app reads from the QR code. */
	public function uri(string $secret, string $user, string $host): string {
		$label = 'FreeSense:' . rawurlencode($user . ($host === '' ? '' : '@' . substr($host, 0, 48)));
		return 'otpauth://totp/' . $label . '?secret=' . $secret . '&issuer=FreeSense';
	}
}
