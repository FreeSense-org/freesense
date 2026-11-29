<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Runtime;

use InvalidArgumentException;

/**
 * The Ethernet rules a zone's anchors hold, as 1.2 writes them: the tag `cpzoneid_<id>_auth` on a client's packets is what the
 * zone's block rule requires, and the dummynet pipes limit and thereby count them. Pure; every value is checked before it
 * becomes rule text.
 */
final class ClientRules {
	public static function tag(int $zoneId): string {
		return "cpzoneid_{$zoneId}_auth";
	}

	public static function sessionAnchor(int $zoneId, string $ip): string {
		return "cpzoneid_{$zoneId}_auth/" . self::ip($ip) . '_32';
	}

	public static function macAnchor(int $zoneId, string $mac): string {
		return "cpzoneid_{$zoneId}_passthrumac/" . str_replace([':', '/'], ['', '_'], self::mac($mac));
	}

	public static function addressAnchor(int $zoneId, string $ip, int $prefix): string {
		return "cpzoneid_{$zoneId}_allowedhosts/" . self::ip($ip) . '_' . $prefix;
	}

	public static function hostAnchor(int $zoneId, int $index): string {
		return "cpzoneid_{$zoneId}_allowedhosts/hostname_$index";
	}

	public static function hostTable(int $zoneId, int $index): string {
		return "cpzoneid_{$zoneId}_hostname_$index";
	}

	/** A signed-in client: bound to its MAC and address, or to the address only when MAC filtering is off. */
	public static function session(int $zoneId, string $ip, ?string $mac, int $up, int $down): string {
		$tag = self::tag($zoneId);
		$ip = self::ip($ip);
		$from = $mac === null ? '' : ' from ' . self::mac($mac);
		$to = $mac === null ? '' : ' to ' . self::mac($mac);
		// ARP must not go through dummynet.
		return "ether pass in quick proto 0x0806$from tag $tag\n"
			. "ether pass out quick proto 0x0806$to\n"
			. "ether pass in quick$from l3 from $ip tag $tag dnpipe $up\n"
			. "ether pass out quick$to l3 to $ip dnpipe $down\n";
	}

	/** A pass-through MAC entry (any address of that card). */
	public static function passthrough(int $zoneId, string $mac, int $up, int $down): string {
		$tag = self::tag($zoneId);
		$mac = self::mac($mac);
		return "ether pass in quick proto 0x0806 from $mac tag $tag\n"
			. "ether pass out quick proto 0x0806 to $mac\n"
			. "ether pass in quick from $mac tag $tag dnpipe $up\n"
			. "ether pass out quick to $mac dnpipe $down\n";
	}

	/** An allowed IP address or hostname: `to` for traffic towards it, `from` for traffic it sends. */
	public static function allowed(int $zoneId, string $operand, string $direction, int $up, int $down, ?string $table = null): string {
		if (preg_match('/\A(?:<cpzoneid_[0-9]+_hostname_[0-9]+>|[0-9.]{7,15}\/[0-9]{1,2})\z/D', $operand) !== 1) {
			throw new InvalidArgumentException('Invalid allowed address.');
		}
		$tag = self::tag($zoneId);
		$rules = $table === null ? '' : "table <$table> persist\n";
		if ($direction === 'to' || $direction === 'both') $rules .= "ether pass in quick l3 to $operand tag $tag dnpipe $up\n";
		if ($direction === 'from' || $direction === 'both') $rules .= "ether pass in quick l3 from $operand tag $tag dnpipe $down\n";
		return $rules;
	}

	private static function ip(string $ip): string {
		if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) throw new InvalidArgumentException('Invalid client address.');
		return $ip;
	}

	private static function mac(string $mac): string {
		if (preg_match('~\A[0-9a-f]{2}(?::[0-9a-f]{2}){5}(?:/(?:[1-9]|[1-3][0-9]|4[0-8]))?\z~D', $mac) !== 1) {
			throw new InvalidArgumentException('Invalid client MAC address.');
		}
		return $mac;
	}

	/**
	 * Sum the counters of the IP rules (ARP does not count as activity or traffic).
	 * @return array{in_bytes:int,in_packets:int,out_bytes:int,out_packets:int,last:int}
	 */
	public static function counters(string $listing): array {
		$totals = ['in_bytes' => 0, 'in_packets' => 0, 'out_bytes' => 0, 'out_packets' => 0, 'last' => 0];
		$direction = null;
		foreach (explode("\n", $listing) as $line) {
			if (preg_match('/\A\s*(?:@[0-9]+ )?ether /', $line) === 1) {
				$direction = str_contains($line, ' proto 0x0806') ? null : (str_contains($line, ' pass in ') ? 'in' : 'out');
			} elseif ($direction !== null && preg_match('/Packets:\s*([0-9]+)\s+Bytes:\s*([0-9]+)/', $line, $match) === 1) {
				$totals[$direction . '_packets'] += (int)$match[1];
				$totals[$direction . '_bytes'] += (int)$match[2];
			} elseif ($direction !== null && preg_match('/Last Active Time:\s*([A-Za-z0-9: ]+?)\s*\]/', $line, $match) === 1) {
				$time = $match[1] === 'N/A' ? false : strtotime($match[1] . ' UTC');
				if ($time !== false) $totals['last'] = max($totals['last'], $time);
			}
		}
		return $totals;
	}
}
