<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Networking;

use FreeSense\Validation\InvalidField;

/**
 * The DUID the DHCPv6 client keeps on disk. 2.0 runs dhcpcd, which writes colon-separated hexadecimal text without a length;
 * the 1.2 dhcp6c file is binary with a two-octet length first. Both are read; the result is the 1.2 normal form (with length).
 */
final readonly class DuidFile {
	public const string PATH = '/var/db/dhcpcd/duid';

	public function __construct(private string $path = self::PATH) {}

	/** The detected DUID in its normal form, or null when there is no file or it holds no valid DUID. */
	public function detected(): ?string {
		$bytes = is_file($this->path) ? file_get_contents($this->path, length: 3 * Dhcp6Duid::MAX_PAYLOAD_OCTETS + 8) : false;
		if ($bytes === false || $bytes === '') {
			return null;
		}
		if (preg_match('/\A[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){3,129}\n?\z/D', $bytes) === 1) {
			try {
				return Dhcp6Duid::parse(trim($bytes))->value;
			} catch (InvalidField) {
				return null;
			}
		}
		// The client writes its own length first; a file that does not start with it is not a DUID file.
		if (strlen($bytes) < 4 || ord($bytes[0]) + 256 * ord($bytes[1]) !== strlen($bytes) - 2) {
			return null;
		}
		try {
			return Dhcp6Duid::parse(implode(':', str_split(bin2hex($bytes), 2)))->value;
		} catch (InvalidField) {
			return null;
		}
	}
}
