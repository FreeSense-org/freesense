<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Voucher;

use InvalidArgumentException;

/**
 * The short (at most 64 bit) RSA key pair of vouchers, in the PEM forms 1.2 stores (PKCS#1 private key, SubjectPublicKeyInfo
 * public key). OpenSSL no longer generates keys this short, so the few DER structures are handled here.
 */
final class VoucherKeys {
	private const string RSA_OID = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";

	/** @return array{private:string,public:string} */
	public static function generate(int $exponent): array {
		if ($exponent < 3 || $exponent > 0xffffffff || ($exponent & 1) === 0) throw new InvalidArgumentException('The voucher key exponent must be an odd number of at least 3.');
		for ($attempt = 0; $attempt < 400; ++$attempt) {
			$p = self::prime();
			$q = self::prime();
			if ($p === $q) continue;
			if ($p < $q) [$p, $q] = [$q, $p];
			$lambda = intdiv($p - 1, self::gcd($p - 1, $q - 1)) * ($q - 1);
			if (self::gcd($exponent, $lambda) !== 1) continue;
			$d = self::inverse($exponent, $lambda);
			$n = self::product($p, $q);
			$integers = [0, $n, $exponent, $d, $p, $q, $d % ($p - 1), $d % ($q - 1), self::inverse($q, $p)];
			$private = self::sequence(implode('', array_map(self::integer(...), $integers)));
			$key = self::sequence(self::integer($n) . self::integer($exponent));
			$public = self::sequence(self::RSA_OID . self::element(0x03, "\0" . $key));
			return ['private' => self::pem('RSA PRIVATE KEY', $private), 'public' => self::pem('PUBLIC KEY', $public)];
		}
		throw new InvalidArgumentException('No key fits this exponent.');
	}

	/** @return array{n:int,e:int} */
	public static function publicKey(string $pem): array {
		[$label, $der] = self::decode($pem);
		$body = self::contents($der, 0x30);
		if ($label === 'PUBLIC KEY') {
			$parts = self::split($body);
			if (count($parts) !== 2 || $parts[1][0] !== 0x03 || ($parts[1][1][0] ?? '') !== "\0") throw new InvalidArgumentException('Not an RSA public key.');
			$body = self::contents(substr($parts[1][1], 1), 0x30);
		} elseif ($label !== 'RSA PUBLIC KEY') {
			throw new InvalidArgumentException('Not an RSA public key.');
		}
		$parts = self::split($body);
		if (count($parts) !== 2) throw new InvalidArgumentException('Not an RSA public key.');
		return ['n' => self::number($parts[0]), 'e' => self::number($parts[1])];
	}

	/** @return array{n:int,e:int,d:int} */
	public static function privateKey(string $pem): array {
		[$label, $der] = self::decode($pem);
		$parts = self::split(self::contents($der, 0x30));
		if ($label === 'PRIVATE KEY') {
			if (count($parts) < 3 || $parts[2][0] !== 0x04) throw new InvalidArgumentException('Not an RSA private key.');
			$parts = self::split(self::contents($parts[2][1], 0x30));
		} elseif ($label !== 'RSA PRIVATE KEY') {
			throw new InvalidArgumentException('Not an RSA private key.');
		}
		if (count($parts) < 4) throw new InvalidArgumentException('Not an RSA private key.');
		return ['n' => self::number($parts[1]), 'e' => self::number($parts[2]), 'd' => self::number($parts[3])];
	}

	/** The low 64 bits of p * q for two 32 bit primes. */
	private static function product(int $p, int $q): int {
		$low = $p * ($q & 0xffff);
		$high = $p * ($q >> 16);
		return Modulus64::add($low, $high << 16);
	}

	private static function prime(): int {
		do {
			// The two top bits set make every product a full 64 bit modulus.
			$candidate = random_int(0xC0000000, 0xFFFFFFFF) | 1;
		} while (!self::isPrime($candidate));
		return $candidate;
	}

	/** Miller-Rabin with the bases 2, 7 and 61 is exact below 4759123141. */
	private static function isPrime(int $n): bool {
		foreach ([3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61] as $small) {
			if ($n % $small === 0) return $n === $small;
		}
		$d = $n - 1;
		$r = 0;
		while (($d & 1) === 0) {
			$d >>= 1;
			++$r;
		}
		$modulus = new Modulus64($n);
		foreach ([2, 7, 61] as $base) {
			$x = $modulus->power($base, $d);
			if ($x === 1 || $x === $n - 1) continue;
			for ($i = 1; $i < $r; ++$i) {
				$x = $modulus->multiply($x, $x);
				if ($x === $n - 1) continue 2;
			}
			return false;
		}
		return true;
	}

	private static function gcd(int $a, int $b): int {
		while ($b !== 0) [$a, $b] = [$b, $a % $b];
		return $a;
	}

	private static function inverse(int $a, int $m): int {
		[$r0, $r1, $t0, $t1] = [$m, $a % $m, 0, 1];
		while ($r1 !== 0) {
			$quotient = intdiv($r0, $r1);
			[$r0, $r1] = [$r1, $r0 - $quotient * $r1];
			[$t0, $t1] = [$t1, $t0 - $quotient * $t1];
		}
		return $t0 < 0 ? $t0 + $m : $t0;
	}

	private static function element(int $tag, string $contents): string {
		$length = strlen($contents);
		$encoded = $length < 128 ? chr($length) : ($length < 256 ? "\x81" . chr($length) : "\x82" . pack('n', $length));
		return chr($tag) . $encoded . $contents;
	}

	private static function sequence(string $contents): string {
		return self::element(0x30, $contents);
	}

	private static function integer(int $value): string {
		$bytes = ltrim(pack('J', $value), "\0");
		if ($bytes === '' || (ord($bytes[0]) & 0x80) !== 0) $bytes = "\0" . $bytes;
		return self::element(0x02, $bytes);
	}

	/** @param array{int,string} $part */
	private static function number(array $part): int {
		$bytes = $part[0] === 0x02 ? ltrim($part[1], "\0") : null;
		if ($bytes === null || strlen($bytes) > 8) throw new InvalidArgumentException('Voucher keys are limited to 64 bits.');
		return unpack('J', str_pad($bytes, 8, "\0", STR_PAD_LEFT))[1];
	}

	private static function contents(string $der, int $tag): string {
		$parts = self::split($der);
		if (count($parts) !== 1 || $parts[0][0] !== $tag) throw new InvalidArgumentException('Malformed key.');
		return $parts[0][1];
	}

	/** @return list<array{int,string}> tag and contents of each element */
	private static function split(string $der): array {
		$parts = [];
		for ($offset = 0, $size = strlen($der); $offset < $size;) {
			if ($offset + 2 > $size) throw new InvalidArgumentException('Malformed key.');
			$tag = ord($der[$offset]);
			$length = ord($der[$offset + 1]);
			$offset += 2;
			if ($length >= 128) {
				$count = $length & 0x7f;
				if ($count < 1 || $count > 2 || $offset + $count > $size) throw new InvalidArgumentException('Malformed key.');
				$length = (int)hexdec(bin2hex(substr($der, $offset, $count)));
				$offset += $count;
			}
			if ($offset + $length > $size) throw new InvalidArgumentException('Malformed key.');
			$parts[] = [$tag, substr($der, $offset, $length)];
			$offset += $length;
		}
		return $parts;
	}

	private static function pem(string $label, string $der): string {
		return "-----BEGIN $label-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END $label-----";
	}

	/** @return array{string,string} */
	private static function decode(string $pem): array {
		if (strlen($pem) > 4096 || preg_match('/-----BEGIN ([A-Z ]{1,32})-----(.*?)-----END \1-----/s', $pem, $match) !== 1) {
			throw new InvalidArgumentException('Not a PEM key.');
		}
		$der = base64_decode((string)preg_replace('/\s+/', '', $match[2]), true);
		if ($der === false || $der === '') throw new InvalidArgumentException('Not a PEM key.');
		return [$match[1], $der];
	}
}
