<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use FreeSense\System\CommandOutput;
use RuntimeException;

/**
 * The data ciphers, auth digests and ECDH curves an OpenVPN editor offers (the pinned openvpn_get_cipherlist(),
 * openvpn_get_digestlist() and openvpn_get_curvelist()). Read from the installed openvpn binary; without it (portable
 * tests, or before the package is installed) the list of OpenVPN 2.6 on OpenSSL 3 is used.
 */
final readonly class CryptoCatalog {
	public const array DEFAULT_CIPHERS = ['AES-128-CBC', 'AES-128-CFB', 'AES-128-CFB1', 'AES-128-CFB8', 'AES-128-GCM', 'AES-128-OFB',
		'AES-192-CBC', 'AES-192-CFB', 'AES-192-CFB1', 'AES-192-CFB8', 'AES-192-GCM', 'AES-192-OFB', 'AES-256-CBC', 'AES-256-CFB',
		'AES-256-CFB1', 'AES-256-CFB8', 'AES-256-GCM', 'AES-256-OFB', 'ARIA-128-CBC', 'ARIA-128-GCM', 'ARIA-192-CBC', 'ARIA-192-GCM',
		'ARIA-256-CBC', 'ARIA-256-GCM', 'CAMELLIA-128-CBC', 'CAMELLIA-192-CBC', 'CAMELLIA-256-CBC', 'CHACHA20-POLY1305'];
	public const array DEFAULT_DIGESTS = ['BLAKE2b512', 'BLAKE2s256', 'SHA1', 'SHA224', 'SHA256', 'SHA3-224', 'SHA3-256', 'SHA3-384', 'SHA3-512',
		'SHA384', 'SHA512', 'SHA512-224', 'SHA512-256', 'SHAKE128', 'SHAKE256'];
	public const array CURVES = ['prime256v1', 'secp384r1', 'secp521r1'];

	/** @param ?list<string> $ciphers @param ?list<string> $digests fixed lists (tests), null to ask the binary */
	public function __construct(private ?array $ciphers = null, private ?array $digests = null, private string $binary = InstanceSupervisor::BINARY) {}

	/** @return array<string,string> cipher => label, plus `none` */
	public function ciphers(): array {
		$names = $this->ciphers ?? $this->native(['--show-ciphers'], '/^([A-Z0-9-]+)\s+\(\d+ bit key/m') ?? self::DEFAULT_CIPHERS;
		sort($names);
		$list = array_combine($names, $names);
		$list['none'] = 'None (No Encryption)';
		return $list;
	}

	/** @return array<string,string> digest => label, plus `none` */
	public function digests(): array {
		$names = $this->digests ?? $this->native(['--show-digests'], '/^([A-Za-z0-9-]+)\s+\d+ bit digest size/m') ?? self::DEFAULT_DIGESTS;
		sort($names);
		$list = array_combine($names, $names);
		$list['none'] = 'None (No Authentication)';
		return $list;
	}

	/** @return array<string,string> */
	public function curves(): array {
		return ['none' => 'Use Default'] + array_combine(self::CURVES, self::CURVES);
	}

	/** @return ?list<string> */
	private function native(array $arguments, string $pattern): ?array {
		if (!is_executable($this->binary)) {
			return null;
		}
		try {
			$output = CommandOutput::read([$this->binary, ...$arguments], 262144);
		} catch (RuntimeException) {
			return null;
		}
		if (preg_match_all($pattern, $output->stdout, $matches) < 1) {
			return null;
		}
		return array_values(array_unique($matches[1]));
	}
}
