<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

use DOMDocument;
use DOMXPath;
use InvalidArgumentException;

/**
 * The IPv4 networks a single-interface appliance accepts management from without an operator rule. Its only interface is
 * also its uplink, so the 1.2 anti-lockout "from any" would open management to whoever reaches it. The default is the
 * private ranges; `lan_webui/sources` replaces them. A prefix shorter than /8 is refused, so "any" cannot be written here.
 */
final class ManagementSources {
	public const array PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'];
	public const int MAXIMUM = 8;

	/** @return list<string> */
	public static function of(DOMDocument $doc): array {
		$text = trim((string)(new DOMXPath($doc))->evaluate('string(/freesense/' . WebUiSettings::SECTION . '/sources)'));
		return $text === '' ? self::PRIVATE : self::parse(preg_split('/\s+/', $text) ?: []);
	}

	/**
	 * Canonical networks (`a.b.c.d/n`), as the packet filter prints them, a host without its /32.
	 * @param list<string> $values
	 * @return list<string>
	 */
	public static function parse(array $values): array {
		$result = [];
		foreach ($values as $value) {
			[$address, $prefix] = array_pad(explode('/', (string)$value, 2), 2, '32');
			if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || preg_match('/\A(?:[89]|[12][0-9]|3[0-2])\z/', $prefix) !== 1
				|| (ip2long($address) & ((1 << (32 - (int)$prefix)) - 1)) !== 0) {
				throw new InvalidArgumentException('Enter IPv4 networks such as 192.168.10.0/24, with a prefix from /8 to /32.');
			}
			$result[] = $prefix === '32' ? $address : "$address/$prefix";
		}
		$result = array_values(array_unique($result));
		if ($result === [] || count($result) > self::MAXIMUM) {
			throw new InvalidArgumentException('Enter one to ' . self::MAXIMUM . ' management networks.');
		}
		return $result;
	}
}
