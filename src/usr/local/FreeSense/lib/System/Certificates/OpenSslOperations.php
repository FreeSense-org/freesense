<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use InvalidArgumentException;
use RuntimeException;

/**
 * Every key, request, certificate and PKCS#12 operation of the Certificates capability, done by the PHP openssl extension.
 * No ASN.1 is written here. Keys and certificates are PEM strings; a temporary OpenSSL configuration is the only file written
 * and it is removed before the call returns.
 */
final class OpenSslOperations {
	public const array TYPES = ['server', 'user', 'ca'];

	/**
	 * Issue a certificate for a new key: self-signed without a parent, otherwise signed by the parent authority.
	 * @param list<AltName> $altNames
	 * @return array{0:string,1:string} certificate PEM and private key PEM
	 */
	public function issue(Subject $subject, KeySpec $spec, int $days, string $type, array $altNames, ?string $parentCertificate = null,
		?string $parentKey = null, ?int $serial = null): array {
		return $this->withConfig($type, $subject, $altNames, function (string $config) use ($subject, $spec, $days, $type, $parentCertificate, $parentKey, $serial): array {
			$key = $this->newKey($spec, $config);
			$request = openssl_csr_new($subject->distinguishedName(), $key, ['digest_alg' => $spec->digest, 'config' => $config]);
			if ($request === false) {
				throw new RuntimeException('OpenSSL could not create the request.');
			}
			return [$this->sign($request, $key, $parentCertificate, $parentKey, $days, $spec->digest, $type, $config, $serial), $this->exportKey($key, $config)];
		});
	}

	/**
	 * @param list<AltName> $altNames
	 * @return array{0:string,1:string} request PEM and private key PEM
	 */
	public function request(Subject $subject, KeySpec $spec, string $type, array $altNames): array {
		return $this->withConfig($type, $subject, $altNames, function (string $config) use ($subject, $spec, $type): array {
			$key = $this->newKey($spec, $config);
			$request = openssl_csr_new($subject->distinguishedName(), $key, ['digest_alg' => $spec->digest, 'config' => $config, 'req_extensions' => 'req_' . $type]);
			if ($request === false || !openssl_csr_export($request, $pem)) {
				throw new RuntimeException('OpenSSL could not create the request.');
			}
			return [$pem, $this->exportKey($key, $config)];
		});
	}

	/**
	 * Sign an existing request with an authority.
	 * @param list<AltName> $altNames
	 */
	public function signRequest(string $requestPem, string $caCertificate, string $caKey, int $days, string $digest, string $type, array $altNames, ?int $serial): string {
		$subject = $this->requestSubject($requestPem);
		return $this->withConfig($type, $subject, $altNames, fn(string $config): string
			=> $this->sign($requestPem, null, $caCertificate, $caKey, $days, $digest, $type, $config, $serial));
	}

	/**
	 * Issue a certificate for an existing private key and subject, for renewal. Signed by the parent, or self-signed without one.
	 * @param array<string,mixed> $subject the parsed subject name (short names as keys)
	 * @param list<AltName> $altNames
	 */
	public function reissue(string $keyPem, array $subject, int $days, string $digest, string $type, array $altNames, ?string $parentCertificate,
		?string $parentKey, ?int $serial): string {
		$common = new Subject((string)(is_array($subject['CN'] ?? null) ? $subject['CN'][0] : ($subject['CN'] ?? 'certificate')));
		return $this->withConfig($type, $common, $altNames, function (string $config) use ($keyPem, $subject, $days, $digest, $type, $parentCertificate, $parentKey, $serial): string {
			$key = openssl_pkey_get_private($keyPem);
			if ($key === false) {
				throw new InvalidArgumentException('The private key cannot be read.');
			}
			$request = openssl_csr_new(array_map(static fn(mixed $value): string => (string)(is_array($value) ? $value[0] : $value), $subject), $key,
				['digest_alg' => $digest, 'config' => $config]);
			if ($request === false) {
				throw new RuntimeException('OpenSSL could not create the request.');
			}
			return $this->sign($request, $key, $parentCertificate, $parentKey, $days, $digest, $type, $config, $serial);
		});
	}

	/** A new unencrypted private key as PKCS#8 PEM. */
	public function newPrivateKey(KeySpec $spec): string {
		return $this->withConfig('user', new Subject('key'), [], fn(string $config): string => $this->exportKey($this->newKey($spec, $config), $config));
	}

	/** Whether the PEM private key belongs to the PEM certificate. */
	public function keyMatches(string $certificate, string $key): bool {
		$parsedKey = @openssl_pkey_get_private($key);
		$parsedCertificate = @openssl_x509_read($certificate);
		return $parsedKey !== false && $parsedCertificate !== false && openssl_x509_check_private_key($parsedCertificate, $parsedKey);
	}

	/** Normalise a pasted private key to unencrypted PKCS#8 PEM, or fail. Encrypted keys and short RSA keys are refused. */
	public function normaliseKey(string $key): string {
		$parsed = @openssl_pkey_get_private(trim($key), '');
		if ($parsed === false) {
			throw new InvalidArgumentException('Enter an unencrypted private key in PEM format.');
		}
		$details = openssl_pkey_get_details($parsed);
		if (!in_array($details['type'] ?? -1, [OPENSSL_KEYTYPE_RSA, OPENSSL_KEYTYPE_EC], true)) {
			throw new InvalidArgumentException('Only RSA and EC private keys are accepted.');
		}
		if (($details['type'] ?? -1) === OPENSSL_KEYTYPE_RSA && ($details['bits'] ?? 0) < 2048) {
			throw new InvalidArgumentException('RSA keys shorter than 2048 bits are not accepted.');
		}
		return $this->withConfig('user', new Subject('key'), [], fn(string $config): string => $this->exportKey($parsed, $config));
	}

	public function requestSubject(string $requestPem): Subject {
		$subject = @openssl_csr_get_subject($requestPem, false);
		if ($subject === false) {
			throw new InvalidArgumentException('Enter a certificate signing request in PEM format.');
		}
		return new Subject((string)(is_array($subject['CN'] ?? null) ? $subject['CN'][0] : ($subject['CN'] ?? 'request')));
	}

	/** Whether a signing request's public key is the key's. */
	public function requestMatchesKey(string $requestPem, string $keyPem): bool {
		$public = @openssl_csr_get_public_key($requestPem);
		$key = @openssl_pkey_get_private($keyPem);
		return $public !== false && $key !== false
			&& hash_equals(openssl_pkey_get_details($public)['key'] ?? '', openssl_pkey_get_details($key)['key'] ?? ' ');
	}

	/**
	 * @param list<string> $chain intermediate certificates (PEM) added to the bundle
	 * @return string the binary PKCS#12 file
	 */
	public function pkcs12(string $certificate, string $key, string $password, array $chain = []): string {
		if (!openssl_pkcs12_export($certificate, $out, $key, $password, $chain === [] ? [] : ['extracerts' => $chain])) {
			throw new RuntimeException('OpenSSL could not create the PKCS#12 file.');
		}
		return $out;
	}

	/** @return array{certificate:string,key:string,chain:list<string>} */
	public function readPkcs12(string $data, string $password): array {
		if (!@openssl_pkcs12_read($data, $parts, $password) || !isset($parts['cert'], $parts['pkey'])) {
			throw new InvalidArgumentException('The PKCS#12 file or its password is wrong. Files that use legacy encryption must be exported again with AES.');
		}
		return ['certificate' => $parts['cert'], 'key' => $parts['pkey'], 'chain' => array_values($parts['extracerts'] ?? [])];
	}

	private function newKey(KeySpec $spec, string $config): \OpenSSLAsymmetricKey {
		$options = ['config' => $config] + ($spec->isRsa() ? ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $spec->bits]
			: ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $spec->curve]);
		$key = openssl_pkey_new($options);
		if ($key === false) {
			throw new RuntimeException('OpenSSL could not generate the key.');
		}
		return $key;
	}

	private function exportKey(\OpenSSLAsymmetricKey $key, string $config): string {
		if (!openssl_pkey_export($key, $pem, null, ['config' => $config])) {
			throw new RuntimeException('OpenSSL could not export the key.');
		}
		return $pem;
	}

	private function sign(mixed $request, ?\OpenSSLAsymmetricKey $ownKey, ?string $parentCertificate, ?string $parentKey, int $days, string $digest,
		string $type, string $config, ?int $serial): string {
		$caKey = $parentKey === null ? $ownKey : openssl_pkey_get_private($parentKey);
		if ($caKey === null || $caKey === false || ($parentCertificate !== null && openssl_x509_read($parentCertificate) === false)) {
			throw new InvalidArgumentException('The signing authority has no usable private key.');
		}
		$certificate = openssl_csr_sign($request, $parentCertificate, $caKey, $days,
			['digest_alg' => $digest, 'config' => $config, 'x509_extensions' => 'ext_' . $type], $serial ?? random_int(1, PHP_INT_MAX >> 1));
		if ($certificate === false || !openssl_x509_export($certificate, $pem)) {
			throw new RuntimeException('OpenSSL could not sign the certificate.');
		}
		return $pem;
	}

	/**
	 * Run an operation with a private temporary OpenSSL configuration holding the extension sections.
	 * @template T
	 * @param list<AltName> $altNames
	 * @param callable(string):T $operation
	 * @return T
	 */
	private function withConfig(string $type, Subject $subject, array $altNames, callable $operation): mixed {
		if (!in_array($type, self::TYPES, true)) {
			throw new InvalidArgumentException('Choose a listed certificate type.');
		}
		if ($altNames === [] && $type === 'server') {
			// Browsers need a subject alternative name, so a server certificate always carries one.
			$cn = $subject->commonName;
			if (filter_var($cn, FILTER_VALIDATE_IP) !== false) {
				$altNames = [new AltName('IP', $cn)];
			} elseif (preg_match('/\A[A-Za-z0-9_.-]{1,253}\z/', $cn) === 1) {
				$altNames = [new AltName('DNS', $cn)];
			}
		}
		$names = [];
		$counts = [];
		foreach ($altNames as $name) {
			$counts[$name->type] = ($counts[$name->type] ?? 0) + 1;
			$names[] = $name->type . '.' . $counts[$name->type] . ' = ' . $name->value;
		}
		$alt = $names === [] ? '' : "subjectAltName = @alt\n";
		$text = "[req]\ndistinguished_name = req_dn\nstring_mask = utf8only\n[req_dn]\n"
			. "[ext_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n$alt"
			. "[ext_server]\nbasicConstraints = CA:FALSE\nkeyUsage = critical,digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n$alt"
			. "[ext_user]\nbasicConstraints = CA:FALSE\nkeyUsage = critical,digitalSignature\nextendedKeyUsage = clientAuth\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid\n$alt"
			. "[req_ca]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\n$alt"
			. "[req_server]\nbasicConstraints = CA:FALSE\nkeyUsage = critical,digitalSignature,keyEncipherment\nextendedKeyUsage = serverAuth\n$alt"
			. "[req_user]\nbasicConstraints = CA:FALSE\nkeyUsage = critical,digitalSignature\nextendedKeyUsage = clientAuth\n$alt"
			. ($names === [] ? '' : "[alt]\n" . implode("\n", $names) . "\n");
		$file = tempnam(sys_get_temp_dir(), 'fs-openssl-');
		if ($file === false || file_put_contents($file, $text) === false) {
			throw new RuntimeException('Could not stage the OpenSSL configuration.');
		}
		try {
			return $operation($file);
		} finally {
			@unlink($file);
		}
	}
}
