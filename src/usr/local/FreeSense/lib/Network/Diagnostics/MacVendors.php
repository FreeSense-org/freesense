<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics;

use Closure;

/** Manufacturer names for MAC prefixes from the optional nmap prefix list, when that file is installed. */
final readonly class MacVendors {
	public const string FILE = '/usr/local/share/nmap/nmap-mac-prefixes';
	private const int MAX_BYTES = 4194304;

	/** @param Closure|null $source returns the prefix list text, or null when unavailable */
	public function __construct(private ?Closure $source = null) {}

	/**
	 * @param list<string> $macs colon-separated MAC addresses
	 * @return array<string,string> MAC => vendor
	 */
	public function lookup(array $macs): array {
		$wanted = [];
		foreach ($macs as $mac) {
			if (preg_match('/\A([0-9a-f]{2}):([0-9a-f]{2}):([0-9a-f]{2}):/i', $mac, $part) === 1) {
				$wanted[strtoupper($part[1] . $part[2] . $part[3])][] = $mac;
			}
		}
		$text = $wanted === [] ? null : ($this->source === null ? self::installed() : ($this->source)());
		if ($text === null) {
			return [];
		}
		$found = [];
		foreach (explode("\n", $text) as $line) {
			if (preg_match('/\A([0-9A-Fa-f]{6}) (.{1,200})\z/', rtrim($line), $match) !== 1 || !isset($wanted[strtoupper($match[1])])) {
				continue;
			}
			$vendor = trim(preg_replace('/[\x00-\x1f\x7f]/', '', $match[2]));
			if ($vendor === '' || preg_match('//u', $vendor) !== 1) {
				continue;
			}
			foreach ($wanted[strtoupper($match[1])] as $mac) {
				$found[$mac] = $vendor;
			}
		}
		return $found;
	}

	private static function installed(): ?string {
		if (!is_file(self::FILE) || filesize(self::FILE) > self::MAX_BYTES) {
			return null;
		}
		$text = file_get_contents(self::FILE);
		return $text === false ? null : $text;
	}
}
