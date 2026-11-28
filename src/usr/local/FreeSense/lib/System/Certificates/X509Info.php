<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use InvalidArgumentException;

/** What the pages show about one X.509 certificate, read with the PHP openssl extension. Holds no key material. */
final readonly class X509Info {
	/** @param list<string> $altNames "DNS:name" style entries */
	private function __construct(public string $subject, public string $issuer, public string $commonName, public string $serialHex, public string $serial,
		public int $notBefore, public int $notAfter, public bool $isCa, public array $altNames, public bool $selfSigned, public string $keyType,
		public int $keyBits, public string $digest, public string $purpose, public string $fingerprint, public string $subjectKeyId) {}

	public static function fromPem(string $pem): self {
		$pem = trim($pem);
		$certificate = str_contains($pem, '-----BEGIN CERTIFICATE-----') ? @openssl_x509_read($pem) : false;
		$parsed = $certificate === false ? false : openssl_x509_parse($certificate, true);
		if ($parsed === false) {
			throw new InvalidArgumentException('Enter a certificate in X.509 PEM format.');
		}
		$details = openssl_pkey_get_details(openssl_pkey_get_public($certificate));
		$extensions = $parsed['extensions'] ?? [];
		$subject = self::dn($parsed['subject'] ?? []);
		$issuer = self::dn($parsed['issuer'] ?? []);
		$alt = [];
		foreach (array_filter(array_map('trim', explode(',', (string)($extensions['subjectAltName'] ?? '')))) as $entry) {
			$alt[] = $entry;
		}
		$constraints = (string)($extensions['basicConstraints'] ?? '');
		$usage = (string)($extensions['extendedKeyUsage'] ?? '');
		$purpose = str_contains($usage, 'TLS Web Server') ? 'server' : (str_contains($usage, 'TLS Web Client') ? 'user' : (str_contains($constraints, 'CA:TRUE') ? 'ca' : 'user'));
		$keyType = ($details['type'] ?? -1) === OPENSSL_KEYTYPE_RSA ? 'RSA' : (($details['type'] ?? -1) === OPENSSL_KEYTYPE_EC ? 'ECDSA' : 'Other');
		return new self($subject, $issuer, (string)($parsed['subject']['CN'] ?? ''), strtoupper(ltrim((string)($parsed['serialNumberHex'] ?? '0'), '0') ?: '0'),
			(string)($parsed['serialNumber'] ?? '0'), (int)$parsed['validFrom_time_t'], (int)$parsed['validTo_time_t'], str_contains($constraints, 'CA:TRUE'),
			$alt, $parsed['subject'] === $parsed['issuer'], $keyType, (int)($details['bits'] ?? 0),
			preg_match('/sha-?(1|224|256|384|512)/i', (string)($parsed['signatureTypeSN'] ?? ''), $sha) === 1 ? 'sha' . $sha[1] : strtolower((string)($parsed['signatureTypeSN'] ?? '')),
			$purpose, (string)openssl_x509_fingerprint($certificate, 'sha256'),
			(string)($extensions['subjectKeyIdentifier'] ?? ''));
	}

	/** @param array<string,mixed> $name */
	private static function dn(array $name): string {
		$parts = [];
		foreach ($name as $key => $value) {
			foreach ((array)$value as $item) {
				$parts[] = $key . '=' . $item;
			}
		}
		return implode(', ', $parts);
	}

	public function days(): int {
		return max(1, (int)ceil(($this->notAfter - $this->notBefore) / 86400));
	}

	public function expired(int $now): bool {
		return $this->notAfter < $now;
	}
}
