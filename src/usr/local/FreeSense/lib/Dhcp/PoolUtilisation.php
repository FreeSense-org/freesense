<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

/**
 * The Pools view of Status > DHCP Leases as the pinned status_dhcp_leases.php: for every dynamic range, how many addresses of it
 * are leased (active leases only) out of its size. Pure: the confirmed subnets and the raw Kea leases are passed in.
 */
final class PoolUtilisation {
	/** More ranges than the settings allow are not read, so the table stays bounded. */
	public const int MAX_RANGES = 256;

	/**
	 * @param list<array<string,mixed>> $subnets confirmed Kea subnets, each with its interface `role` and `pools` (`from - to`)
	 * @param list<mixed> $leases raw `lease4-get-all` rows
	 * @return list<array{interface:?string,from:string,to:string,used:int,capacity:int,percent:int}> ordered by interface then range start
	 */
	public static function rows(array $subnets, array $leases, int $now): array {
		$ranges = [];
		foreach ($subnets as $subnet) {
			foreach (is_array($subnet['pools'] ?? null) ? $subnet['pools'] : [] as $pool) {
				$range = is_array($pool) && is_string($pool['pool'] ?? null) ? self::range($pool['pool']) : null;
				if ($range === null || count($ranges) >= self::MAX_RANGES) continue;
				$ranges[] = ['id' => $subnet['id'] ?? null, 'interface' => is_string($subnet['role'] ?? null) ? $subnet['role'] : null,
					'first' => $range[0], 'last' => $range[1], 'used' => 0];
			}
		}
		foreach ($leases as $lease) {
			if (!is_array($lease) || ($lease['state'] ?? null) !== 0 || !is_string($lease['ip-address'] ?? null)
				|| !is_int($lease['valid-lft'] ?? null) || !is_int($lease['cltt'] ?? null)
				|| ($lease['valid-lft'] !== 4294967295 && $lease['cltt'] + $lease['valid-lft'] <= $now)) {
				continue;
			}
			$address = ip2long($lease['ip-address']);
			if ($address === false) continue;
			foreach ($ranges as $index => $range) {
				if (($lease['subnet-id'] ?? null) === $range['id'] && $address >= $range['first'] && $address <= $range['last']) {
					$ranges[$index]['used']++;
					break;
				}
			}
		}
		usort($ranges, static fn(array $a, array $b): int => [(string)$a['interface'], $a['first']] <=> [(string)$b['interface'], $b['first']]);
		return array_map(static function (array $range): array {
			$capacity = $range['last'] - $range['first'] + 1;
			return ['interface' => $range['interface'], 'from' => long2ip($range['first']), 'to' => long2ip($range['last']),
				'used' => $range['used'], 'capacity' => $capacity, 'percent' => (int)floor($range['used'] * 100 / $capacity)];
		}, $ranges);
	}

	/** @return ?array{int,int} first and last address of a Kea `from - to` pool */
	private static function range(string $pool): ?array {
		if (!preg_match('/\A(\d{1,3}(?:\.\d{1,3}){3}) - (\d{1,3}(?:\.\d{1,3}){3})\z/', $pool, $match)) return null;
		$first = ip2long($match[1]);
		$last = ip2long($match[2]);
		return $first === false || $last === false || $first > $last ? null : [$first, $last];
	}
}
