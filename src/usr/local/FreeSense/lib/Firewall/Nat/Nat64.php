<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use DOMDocument;
use DOMXPath;
use FreeSense\Firewall\InterfaceSelectors;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use InvalidArgumentException;

/**
 * NAT64 (RFC 6146) as the 1.2 rule option: a pass rule for IPv6 traffic to the translation prefix that PF turns into IPv4
 * (`af-to`). The rule field `nat64` names the IPv4 source: `auto` (the WAN), `address:<role>`, or an IPv4 host or pool subnet.
 * Unless `system/allow_nat64_prefix_override` allows another one, the destination is the well-known prefix.
 */
final class Nat64 {
	public const string PREFIX = '64:ff9b::/96';
	public const array FIELD = ['type' => 'string', 'maxBytes' => 49, 'required' => false];
	/** The parts of the well-known prefix that stand for non-global IPv4 addresses (1.2 `_nat64reserved_`). */
	private const array RESERVED = ['64:ff9b::/104', '64:ff9b::a00:0/104', '64:ff9b::6440:0/106', '64:ff9b::7f00:0/104', '64:ff9b::a9fe:0/112',
		'64:ff9b::ac10:0/108', '64:ff9b::c000:0/120', '64:ff9b::c000:200/120', '64:ff9b::c058:6300/120', '64:ff9b::c0a8:0/112',
		'64:ff9b::c612:0/111', '64:ff9b::c633:6400/120', '64:ff9b::cb00:7100/120', '64:ff9b::e000:0/100', '64:ff9b::f000:0/100',
		'64:ff9b::ffff:ffff/128'];

	public static function valid(mixed $value): bool {
		if (!is_string($value)) {
			return false;
		}
		if ($value === 'auto' || (InterfaceSelectors::stored($value) && str_starts_with($value, 'address:'))
			|| (InterfaceSelectors::native($value) && str_ends_with($value, ':0)'))) {
			return true;
		}
		$ip = IpLiteral::ipv4HostOrNetwork($value);
		return $ip !== null && $ip->selector() === $value && $ip->isIpv4Unicast();
	}

	/** Compiled records name the device of the source and, without the override, the well-known prefix. */
	public static function resolve(DOMDocument $doc, array $records): array {
		$override = (new DOMXPath($doc))->query('/*/system/allow_nat64_prefix_override')->length > 0;
		foreach ($records as $index => $record) {
			$source = is_array($record) ? ($record['nat64'] ?? null) : null;
			if (!is_string($source)) {
				continue;
			}
			if ($source === 'auto' || str_starts_with($source, 'address:')) {
				$role = $source === 'auto' ? 'wan' : substr($source, 8);
				try {
					$records[$index]['nat64'] = '(' . InterfaceBinding::forRole($doc, $role)->device . ':0)';
				} catch (InvalidArgumentException) {
					throw new InvalidArgumentException("A NAT64 rule translates to the $role interface, which is not assigned.");
				}
			}
			if (!$override) {
				$records[$index]['destination'] = self::PREFIX;
			}
		}
		return $records;
	}

	public static function translation(string $source): string {
		return ' af-to inet from ' . $source;
	}

	/** @param list<string> $destinations of the loaded NAT64 rules @return list<string> */
	public static function blocks(array $destinations, string $log): array {
		if (!in_array(self::PREFIX, $destinations, true)) {
			return [];
		}
		$lines = [];
		foreach (['in', 'out'] as $direction) {
			foreach (self::RESERVED as $network) {
				$lines[] = "block drop $direction$log quick inet6 from any to $network";
			}
		}
		return $lines;
	}
}
