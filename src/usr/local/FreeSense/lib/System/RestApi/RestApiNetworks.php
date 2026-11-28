<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

/**
 * The "Allowed networks" list of System > REST API: addresses and networks (CIDR) separated by spaces, as the pinned
 * `restapi/allowednetworks` stored them. An empty list allows every address that can reach the API. Pure functions.
 */
final class RestApiNetworks {
	public const int MAX_ENTRIES = 64;

	/** @return list<string> the entries of a list text, split on blanks and commas */
	public static function split(string $text): array {
		return array_values(array_filter(preg_split('/[\s,]+/', trim($text)) ?: [], static fn(string $item): bool => $item !== ''));
	}

	/** Whether the entry is an IPv4 or IPv6 address, or an address with a prefix length. */
	public static function valid(string $entry): bool {
		[$address, $length] = array_pad(explode('/', $entry, 2), 2, null);
		$packed = filter_var($address, FILTER_VALIDATE_IP) === false ? false : inet_pton($address);
		if ($packed === false) {
			return false;
		}
		return $length === null || (preg_match('/\A(?:0|[1-9][0-9]{0,2})\z/', $length) === 1 && (int)$length <= strlen($packed) * 8);
	}

	/** @param list<string> $entries only the valid entries of a list reach this */
	public static function contains(array $entries, string $client): bool {
		$packed = filter_var($client, FILTER_VALIDATE_IP) === false ? false : inet_pton($client);
		if ($packed === false) {
			return false;
		}
		if (strlen($packed) === 16 && str_starts_with($packed, "\0\0\0\0\0\0\0\0\0\0\xff\xff")) {
			$packed = substr($packed, 12);
		}
		foreach ($entries as $entry) {
			[$address, $length] = array_pad(explode('/', $entry, 2), 2, null);
			$network = inet_pton($address);
			if ($network === false || strlen($network) !== strlen($packed)) {
				continue;
			}
			$bits = $length === null ? strlen($network) * 8 : (int)$length;
			$whole = intdiv($bits, 8);
			$rest = $bits % 8;
			if (substr($packed, 0, $whole) !== substr($network, 0, $whole)) {
				continue;
			}
			if ($rest === 0 || (ord($packed[$whole]) & (0xff << (8 - $rest) & 0xff)) === (ord($network[$whole]) & (0xff << (8 - $rest) & 0xff))) {
				return true;
			}
		}
		return false;
	}
}
