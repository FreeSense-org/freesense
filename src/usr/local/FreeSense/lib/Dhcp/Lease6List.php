<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use FreeSense\Network\IpLiteral;

/**
 * Status > DHCPv6 Leases: the operator fields of Kea leases and delegated prefixes, filtered and paged on the server
 * (pinned status_dhcpv6_leases.php lists both tables; this keeps one list with a type filter).
 */
final class Lease6List {
	public const int PAGE_SIZE = 50;
	public const array STATES = ['all', 'active', 'expired', 'declined', 'reclaimed', 'released'];
	public const array TYPES = ['all', 'na', 'pd'];

	/** @param array<int,array{role:string}> $subnets @param list<array{duid:string}> $mappings static mappings by role */
	public static function project(array $lease, array $subnets, array $reserved, int $now): ?array {
		$type = $lease['type'] ?? null;
		$address = IpLiteral::parse((string)($lease['ip-address'] ?? ''));
		$start = $lease['cltt'] ?? null;
		$lifetime = $lease['valid-lft'] ?? null;
		$state = $lease['state'] ?? null;
		if (!in_array($type, ['IA_NA', 'IA_PD'], true) || $address?->version() !== 6 || !is_int($start) || !is_int($lifetime) || !is_int($state)) {
			return null;
		}
		$expires = $lifetime === 4294967295 ? null : $start + $lifetime;
		$duid = is_string($lease['duid'] ?? null) && preg_match('/\A[0-9a-f]{2}(?::[0-9a-f]{2}){1,129}\z/i', $lease['duid']) ? strtolower($lease['duid']) : null;
		$host = is_string($lease['hostname'] ?? null) && preg_match('/\A[A-Za-z0-9._-]{1,253}\z/', $lease['hostname']) ? rtrim($lease['hostname'], '.') : '';
		$prefix = $type === 'IA_PD' && is_int($lease['prefix-len'] ?? null) ? $lease['prefix-len'] : null;
		$subnet = $lease['subnet-id'] ?? null;
		return [
			'address' => $address->selector() . ($prefix === null ? '' : "/$prefix"), 'type' => $type === 'IA_PD' ? 'pd' : 'na',
			'iaid' => is_int($lease['iaid'] ?? null) ? $lease['iaid'] : null, 'duid' => $duid, 'hostname' => $host,
			'interface' => is_int($subnet) ? ($subnets[$subnet]['role'] ?? null) : null,
			'starts' => $start, 'expires' => $expires,
			'state' => match ($state) { 0 => $expires !== null && $expires <= $now ? 'expired' : 'active', 1 => 'declined', 2 => 'reclaimed', 3 => 'released', default => 'unknown' },
			'reserved' => $duid !== null && in_array($duid, $reserved, true),
		];
	}

	/** @return array{leases:list<array>,total:int,page:int,pages:int} */
	public static function page(array $rows, string $search, string $state, string $type, int $page): array {
		$term = strtolower(trim($search));
		$rows = array_values(array_filter($rows, static fn(array $row): bool => ($state === 'all' || $row['state'] === $state)
			&& ($type === 'all' || $row['type'] === $type)
			&& ($term === '' || str_contains(strtolower(implode(' ', [$row['address'], $row['duid'] ?? '', $row['hostname'], $row['interface'] ?? ''])), $term))));
		usort($rows, static fn(array $a, array $b): int => [$a['type'], inet_pton(explode('/', $a['address'])[0])] <=> [$b['type'], inet_pton(explode('/', $b['address'])[0])]);
		$pages = max(1, (int)ceil(count($rows) / self::PAGE_SIZE));
		$page = min(max(1, $page), $pages);
		return ['leases' => array_slice($rows, ($page - 1) * self::PAGE_SIZE, self::PAGE_SIZE), 'total' => count($rows), 'page' => $page, 'pages' => $pages];
	}
}
