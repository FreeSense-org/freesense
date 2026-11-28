<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Packages;

use FreeSense\Validation\InvalidField;

/**
 * One custom package repository as System > Package Manager > Repositories keeps it (`packagerepos/pkgrepo`). The rules are
 * those of the pinned release: an https address, a name that cannot claim a FreeSense or FreeBSD repository, a fingerprint or
 * public key to verify the catalogue with, and an explicit acknowledgement for an unsigned repository. The priority is never
 * stored: the position in the list decides it, always below every FreeSense repository.
 */
final readonly class PackageRepository {
	public const array SIGNATURES = ['fingerprints', 'pubkey', 'none'];
	public const int MAX_CUSTOM = 5;
	public const int PRIORITY_TOP = 5;
	public const int PRIORITY_FREEBSD = 0;
	public const string FREEBSD = 'FreeBSD-ports';

	public function __construct(public string $id, public string $name, public string $descr, public string $url, public string $signatureType,
		public string $key, public bool $enable, public bool $ackUnsigned) {}

	/** The repository name: it names a file, a pkg repository and a key directory. */
	public static function nameValid(string $name): bool {
		return preg_match('/\A[a-z][a-z0-9_-]{1,31}\z/D', $name) === 1 && preg_match('/\A(freesense|freebsd)/', $name) !== 1;
	}

	/** An https URL with a host and an optional path; nothing that could smuggle anything into the generated configuration file. */
	public static function urlValid(string $url): bool {
		if ($url === '' || strlen($url) > 255 || preg_match('/\A[A-Za-z0-9._~:\/?#\[\]@!$&()*+,;=%-]+\z/D', $url) !== 1) {
			return false;
		}
		$parts = parse_url($url);
		if (!is_array($parts) || ($parts['scheme'] ?? '') !== 'https' || ($parts['host'] ?? '') === ''
			|| isset($parts['user']) || isset($parts['pass']) || isset($parts['query']) || isset($parts['fragment'])) {
			return false;
		}
		if (isset($parts['port']) && ($parts['port'] < 1 || $parts['port'] > 65535)) {
			return false;
		}
		if (preg_match('/\A[A-Za-z0-9.-]+\z/D', $parts['host']) !== 1 && filter_var(trim($parts['host'], '[]'), FILTER_VALIDATE_IP) === false) {
			return false;
		}
		return !isset($parts['path']) || preg_match('/\A[A-Za-z0-9._~\/:@%+-]*\z/D', $parts['path']) === 1;
	}

	/** The 64 hexadecimal digits of a fingerprint given alone or as pkg's two-line file; null when it is neither. */
	public static function fingerprintHex(string $text): ?string {
		$text = trim($text);
		if (preg_match('/\A[0-9a-fA-F]{64}\z/D', $text) === 1) {
			return strtolower($text);
		}
		if (preg_match('/\Afunction:\s*"?sha256"?\s*[\r\n]+fingerprint:\s*"?([0-9a-fA-F]{64})"?\z/D', $text, $found) === 1) {
			return strtolower($found[1]);
		}
		return null;
	}

	/** The base64 body of a PEM public key, or null. The pasted text may have lost its line breaks; a certificate or private key is refused. */
	public static function publicKeyBody(string $pem): ?string {
		$pem = trim($pem);
		if (strlen($pem) > 4096 || preg_match('/\A-----BEGIN PUBLIC KEY-----\s*([A-Za-z0-9+\/=\s]+?)\s*-----END PUBLIC KEY-----\z/D', $pem, $found) !== 1) {
			return null;
		}
		$body = (string)preg_replace('/\s+/', '', $found[1]);
		if ($body === '' || preg_match('/\A[A-Za-z0-9+\/]+={0,2}\z/D', $body) !== 1) {
			return null;
		}
		if (function_exists('openssl_pkey_get_public') && openssl_pkey_get_public(self::publicKeyPem($body)) === false) {
			return null;
		}
		return $body;
	}

	/** The file pkg reads: the body in 64-character lines between the markers. */
	public static function publicKeyPem(string $body): string {
		return "-----BEGIN PUBLIC KEY-----\n" . chunk_split($body, 64, "\n") . "-----END PUBLIC KEY-----\n";
	}

	/** The fingerprint pkg shows for this key: the SHA-256 of the public key file. */
	public function fingerprint(): ?string {
		return match ($this->signatureType) {
			'fingerprints' => $this->key,
			'pubkey' => hash('sha256', self::publicKeyPem($this->key)),
			default => null,
		};
	}

	/**
	 * Check a submitted repository and build it. $others are the other configured repositories (without this one). A blank key keeps
	 * the stored one when the signature type is unchanged ($existing).
	 * @param array<string,mixed> $input
	 * @param list<self> $others
	 * @throws InvalidField naming the field
	 */
	public static function fromInput(array $input, array $others, string $id, ?self $existing = null): self {
		$name = (string)($input['name'] ?? '');
		if (!self::nameValid($name)) {
			throw new InvalidField('name', 'The name must be 2-32 lowercase letters, digits, "-" or "_", start with a letter, and not start with "freesense" or "freebsd".');
		}
		foreach ($others as $other) {
			if ($other->name === $name) {
				throw new InvalidField('name', 'A repository with that name already exists.');
			}
		}
		if ($existing === null && count($others) >= self::MAX_CUSTOM) {
			throw new InvalidField('name', 'At most ' . self::MAX_CUSTOM . ' custom repositories are supported.');
		}
		$descr = trim((string)($input['descr'] ?? ''));
		if (strlen($descr) > 120) {
			throw new InvalidField('descr', 'The description is limited to 120 characters.');
		}
		$url = (string)($input['url'] ?? '');
		if (!self::urlValid($url)) {
			throw new InvalidField('url', 'The URL must be an https:// address without a user name, password or query.');
		}
		$type = (string)($input['signature_type'] ?? '');
		if (!in_array($type, self::SIGNATURES, true)) {
			throw new InvalidField('signature_type', 'Choose how the repository is verified.');
		}
		$text = (string)($input['key'] ?? '');
		if (trim($text) === '' && $existing !== null && $existing->signatureType === $type) {
			$key = $existing->key;
		} elseif ($type === 'fingerprints') {
			$key = self::fingerprintHex($text) ?? throw new InvalidField('key', 'The fingerprint must be 64 hexadecimal digits (SHA-256).');
		} elseif ($type === 'pubkey') {
			$key = self::publicKeyBody($text) ?? throw new InvalidField('key', 'The public key must be a PEM "PUBLIC KEY" block.');
		} else {
			$key = '';
		}
		if ($type === 'none' && !(bool)($input['ack_unsigned'] ?? false)) {
			throw new InvalidField('ack_unsigned', 'Confirm that you understand an unsigned repository cannot be verified.');
		}
		return new self($id, $name, $descr, rtrim($url, '/'), $type, $key, (bool)($input['enable'] ?? false), $type === 'none');
	}

	/**
	 * The priority of each repository by name: list order is priority order, first custom repository highest.
	 * @param list<self> $repos
	 * @return array<string,int>
	 */
	public static function priorities(array $repos): array {
		$result = [];
		$next = self::PRIORITY_TOP;
		foreach ($repos as $repo) {
			$result[$repo->name] = max($next--, self::PRIORITY_FREEBSD + 1);
		}
		return $result;
	}
}
