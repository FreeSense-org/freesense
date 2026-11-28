<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

/** Split a native state endpoint (`192.0.2.1:80` or `[2001:db8::1]:443`) into its address and port. */
final class PfEndpoint {
	/** @return array{0:string,1:?string} */
	public static function split(string $endpoint): array {
		if (preg_match('/\A\[([0-9a-f:.]+)\]:([0-9]{1,5})\z/i', $endpoint, $m) || preg_match('/\A([0-9.]+):([0-9]{1,5})\z/', $endpoint, $m)) {
			return [$m[1], $m[2]];
		}
		return [$endpoint, null];
	}

	/** Address order: IPv4 before IPv6, then by numeric value. Unparsable text sorts last. */
	public static function key(string $address): string {
		$packed = @inet_pton($address);
		return $packed === false ? "\xff" . $address : (strlen($packed) === 4 ? "\x04" : "\x06") . $packed;
	}
}
