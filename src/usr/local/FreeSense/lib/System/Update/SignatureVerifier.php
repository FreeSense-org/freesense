<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use RuntimeException;

/**
 * Ed25519 detached signatures with PHP's openssl extension (tested on PHP 8.6 with OpenSSL 3: `openssl_verify` accepts an Ed25519
 * key with algorithm 0). The extension is part of the appliance's core set; nothing here uses sodium or starts a process. A public
 * key travels as base64 of its raw 32 bytes and is wrapped into a SubjectPublicKeyInfo for OpenSSL. A signature file is the
 * base64 of the raw 64 bytes on one line.
 */
final readonly class SignatureVerifier {
	private const string SPKI_PREFIX = "\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
	public const int KEY_BYTES = 32;
	public const int SIGNATURE_BYTES = 64;

	/** The key id: the first 16 hex characters of the SHA-256 of the raw public key; null when the key is not 32 base64 bytes. */
	public function keyId(string $publicBase64): ?string {
		$raw = self::decode($publicBase64, self::KEY_BYTES);
		return $raw === null ? null : substr(hash('sha256', $raw), 0, 16);
	}

	/** Whether $signatureBase64 is a valid signature of exactly $message by the key. Any malformed input is simply false. */
	public function verify(string $message, string $signatureBase64, string $publicBase64): bool {
		if (!extension_loaded('openssl')) {
			throw new RuntimeException('The openssl extension is required to verify updates.');
		}
		$signature = self::decode($signatureBase64, self::SIGNATURE_BYTES);
		$key = self::decode($publicBase64, self::KEY_BYTES);
		if ($signature === null || $key === null) {
			return false;
		}
		$pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode(self::SPKI_PREFIX . $key), 64, "\n") . "-----END PUBLIC KEY-----\n";
		$public = openssl_pkey_get_public($pem);
		if ($public === false) {
			return false;
		}
		return openssl_verify($message, $signature, $public, 0) === 1;
	}

	/** The base64 raw key from the contents of a key file: that base64 itself, or a PEM public key of an Ed25519 key. */
	public function keyFromFile(string $contents): ?string {
		$text = trim($contents);
		if (preg_match('/\A-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+\/=\s]+?)\s*-----END PUBLIC KEY-----\z/', $text, $match) === 1) {
			$der = base64_decode((string)preg_replace('/\s+/', '', $match[1]), true);
			if ($der === false || strlen($der) !== strlen(self::SPKI_PREFIX) + self::KEY_BYTES || !str_starts_with($der, self::SPKI_PREFIX)) {
				return null;
			}
			return base64_encode(substr($der, -self::KEY_BYTES));
		}
		return self::decode($text, self::KEY_BYTES) === null ? null : $text;
	}

	private static function decode(string $base64, int $length): ?string {
		$raw = base64_decode(trim($base64), true);
		return $raw !== false && strlen($raw) === $length ? $raw : null;
	}
}
