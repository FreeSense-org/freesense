<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use InvalidArgumentException;

/** Resolve flattened port alias members and coalesce the union before emitting native rule selectors. */
final readonly class PortIntervals {
	private function __construct(public array $bounds) {}

	/** Preserve service names until a concrete transport is known. */
	public static function canonicalMember(string $value): ?string {
		if (strlen($value) > 65) {
			return null;
		}
		$parts = explode(':', $value, 3);
		if (count($parts) > 2) {
			return null;
		}
		$named = false;
		foreach ($parts as $i => $part) {
			if (ctype_digit($part) && strlen($part) <= 5 && PortRange::validPort((int)$part)) {
				$parts[$i] = (string)(int)$part;
			} elseif (preg_match('/\A[a-zA-Z][a-zA-Z0-9_-]{0,31}\z/', $part)) {
				$parts[$i] = strtolower($part);
				$named = true;
			} else {
				return null;
			}
		}
		if ($named) {
			// Both ends must describe an ordered range in at least one common native service namespace.
			$ordered = array_any(['tcp', 'udp', 'sctp'], static function (string $proto) use ($parts): bool {
				$ports = array_map(static fn(string $part): int|false => ctype_digit($part) ? (int)$part : getservbyname($part, $proto), $parts);
				return !in_array(false, $ports, true) && $ports[0] <= ($ports[1] ?? $ports[0]);
			});
			if (!$ordered) {
				return null;
			}
		} elseif (isset($parts[1]) && (int)$parts[0] > (int)$parts[1]) {
			return null;
		}
		return implode(':', $parts);
	}

	public static function resolve(array $members, string $protocol, callable $servicePort = getservbyname(...)): self {
		if (!in_array($protocol, ['tcp', 'udp', 'sctp'], true) || !array_is_list($members)
			|| !$members || count($members) > AliasGraph::MAX_RESOLVED_MEMBERS) {
			throw new InvalidArgumentException('Choose a port protocol and a nonempty bounded list of alias members.');
		}
		$ranges = [];
		foreach ($members as $member) {
			if (!is_string($member) || strlen($member) > 65) {
				throw new InvalidArgumentException('Port alias members must be port numbers, services, or inclusive ranges.');
			}
			$parts = explode(':', $member, 3);
			$first = self::port($parts[0], $protocol, $servicePort);
			$last = isset($parts[1]) ? self::port($parts[1], $protocol, $servicePort) : $first;
			if (count($parts) > 2 || $last < $first) {
				throw new InvalidArgumentException('Port alias range ends must be in ascending order.');
			}
			$ranges[] = [$first, $last];
		}
		sort($ranges, SORT_REGULAR);
		$merged = [];
		foreach ($ranges as [$first, $last]) {
			$index = array_key_last($merged);
			if ($index !== null && $first <= $merged[$index][1] + 1) {
				$merged[$index][1] = max($last, $merged[$index][1]);
			} else {
				$merged[] = [$first, $last];
			}
		}
		return new self($merged);
	}

	private static function port(string $value, string $protocol, callable $servicePort): int {
		if (ctype_digit($value) && strlen($value) <= 5) {
			$port = (int)$value;
		} elseif (preg_match('/\A[a-zA-Z][a-zA-Z0-9_-]{0,31}\z/', $value)) {
			$port = $servicePort($value, $protocol);
		} else {
			$port = false;
		}
		if (!PortRange::validPort($port)) {
			throw new InvalidArgumentException("Unknown or invalid $protocol port in alias.");
		}
		return $port;
	}
}
