<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\SetupGuide;

use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * The LAN DHCP pool follows a changed LAN network, as the 1.2 setup wizard did: a range inside the new subnet stays; otherwise it
 * is placed in the larger part of the subnet beside the LAN address, clear of the first and last ten addresses where there is room.
 */
final class LanDhcpRange {
	/** @return array{from:string,to:string}|null null when the stored range already fits */
	public static function propose(string $address, int $prefix, ?string $from, ?string $to): ?array {
		$mask = -1 << (32 - $prefix);
		$network = ip2long($address) & $mask & 0xFFFFFFFF;
		$broadcast = $network | (~$mask & 0xFFFFFFFF);
		$inside = static function (?string $value) use ($network, $broadcast): bool {
			$number = $value === null ? false : ip2long($value);
			return $number !== false && $number > $network && $number < $broadcast;
		};
		if ($inside($from) && $inside($to)) {
			$lan = ip2long($address);
			if ($lan < ip2long((string)$from) || $lan > ip2long((string)$to)) {
				return null;
			}
		}
		$lan = ip2long($address);
		$below = $lan - $network + 1;
		$above = $broadcast - $lan + 1;
		if ($above >= $below) {
			[$first, $last] = $above > 30 ? [$lan + 9, $broadcast - 10] : [$lan + 1, $broadcast - 1];
		} else {
			[$first, $last] = $below > 30 ? [$network + 10, $lan - 9] : [$network + 1, $lan - 1];
		}
		return $first > $last ? null : ['from' => long2ip($first), 'to' => long2ip($last)];
	}

	/** Write the new pool of an existing `dhcpd/lan`; returns it, or null when nothing had to change. */
	public static function follow(DOMDocument $doc, string $address, int $prefix): ?array {
		$path = new DOMXPath($doc);
		$range = $path->query('/freesense/dhcpd/lan/range')->item(0);
		if (!$range instanceof DOMElement || $prefix < 1 || $prefix > 30) {
			return null;
		}
		$read = static function (string $name) use ($path, $range): ?string {
			$value = trim((string)$path->evaluate("string(./$name)", $range));
			return $value === '' ? null : $value;
		};
		$next = self::propose($address, $prefix, $read('from'), $read('to'));
		if ($next === null) {
			return null;
		}
		foreach ($next as $name => $value) {
			$node = $path->query("./$name", $range)->item(0) ?? $range->appendChild($doc->createElement($name));
			$node->textContent = $value;
		}
		return $next;
	}
}
