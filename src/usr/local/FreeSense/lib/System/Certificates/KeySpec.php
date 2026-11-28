<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use InvalidArgumentException;

/**
 * Key type, size or curve and signature digest of a certificate or authority. Only strong values exist: RSA from 2048 bits,
 * the NIST curves and SHA-2. The pinned lists also offered 1024-bit RSA, SHA-1, SHA-224 and legacy curves; those are dropped.
 */
final readonly class KeySpec {
	public const array TYPES = ['RSA', 'ECDSA'];
	public const array RSA_BITS = [2048, 3072, 4096, 7680];
	public const array CURVES = ['prime256v1', 'secp384r1', 'secp521r1'];
	public const array DIGESTS = ['sha256', 'sha384', 'sha512'];

	public function __construct(public string $type = 'RSA', public int $bits = 2048, public string $curve = 'prime256v1', public string $digest = 'sha256') {
		if (!in_array($type, self::TYPES, true) || !in_array($bits, self::RSA_BITS, true)
			|| !in_array($curve, self::CURVES, true) || !in_array($digest, self::DIGESTS, true)) {
			throw new InvalidArgumentException('Choose a listed key type, key length, curve and digest.');
		}
	}

	/** @param array<string,mixed> $values the keytype, keylen, ecname and digest_alg form fields, with an optional field prefix */
	public static function fromValues(array $values, string $prefix = ''): self {
		return new self($values[$prefix . 'keytype'] ?? 'RSA', (int)($values[$prefix . 'keylen'] ?? 2048),
			$values[$prefix . 'ecname'] ?? 'prime256v1', $values[$prefix . 'digest_alg'] ?? $values['digest_alg'] ?? 'sha256');
	}

	public function isRsa(): bool {
		return $this->type === 'RSA';
	}
}
