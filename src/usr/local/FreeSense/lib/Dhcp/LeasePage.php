<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use FreeSense\Network\IpLiteral;
use FreeSense\Validation\TextFormat;
use RuntimeException;

/** Project only operator-facing fields from a bounded, ordered Kea page. */
final class LeasePage {
	public const int MAX_ROWS = 100;
	public const int DEFAULT_ROWS = 50;

	/** @param list<array<string,mixed>> $subnets the confirmed Kea subnets, each with its interface `role` */
	public static function read(array $reply, array $subnets, ?string $after, int $limit, int $now, bool $includeReservation = false): array {
		$rows = $reply['arguments']['leases'] ?? [];
		$result = $reply['result'] ?? null;
		$served = [];
		foreach ($subnets as $subnet) {
			$network = IpLiteral::parse($subnet['subnet'] ?? '');
			if ($network?->version() !== 4 || !is_int($subnet['id'] ?? null)) {
				throw new RuntimeException('Kea supplied an invalid DHCPv4 subnet.');
			}
			$served[$subnet['id']] = [$network, $subnet];
		}
		if ($served === [] || !in_array($result, [0,3], true)
			|| !is_array($rows) || !array_is_list($rows) || count($rows) > $limit + 1 || (($result === 3) !== ($rows === []))) {
			throw new RuntimeException('Kea supplied an invalid DHCPv4 lease page.');
		}
		$last = $after === null ? 0 : ip2long($after);
		$leases = [];
		$next = null;
		foreach ($rows as $index => $row) {
			$address = $row['ip-address'] ?? null;
			$literal = is_string($address) ? IpLiteral::parse($address) : null;
			if ($literal?->version() !== 4 || $literal->prefix !== null || ip2long($address) <= $last) {
				throw new RuntimeException('Kea supplied an invalid or out-of-order lease address.');
			}
			$last = ip2long($address);
			if ($index === $limit) {
				$next = $rows[$index - 1]['ip-address'];
				break;
			}
			$id = $row['subnet-id'] ?? null;
			[$network, $subnet] = is_int($id) && isset($served[$id]) ? $served[$id] : [null, null];
			if ($network === null || !$network->overlaps($literal)) continue;
			$leases[] = ['interface'=>$subnet['role'] ?? null] + self::project($row, $subnet['reservations'] ?? [], $now,$includeReservation);
		}
		return ['state'=>'running', 'leases'=>$leases, 'next'=>$next];
	}

	private static function project(array $row, array $reservations, int $now, bool $includeReservation): array {
		$mac = is_string($row['hw-address'] ?? null) ? StaticMapping::mac($row['hw-address']) : null;
		$client = is_string($row['client-id'] ?? null) ? StaticMapping::clientId($row['client-id']) : null;
		$host = $row['hostname'] ?? '';
		$host = is_string($host) && TextFormat::Hostname->accepts($host) ? $host : null;
		$start = $row['cltt'] ?? null;
		$lifetime = $row['valid-lft'] ?? null;
		$state = $row['state'] ?? null;
		if (!is_int($start) || $start < 0 || $start > 253402300799 || !is_int($lifetime) || $lifetime < 0
			|| $lifetime > 4294967295 || !is_int($state) || $state < 0 || $state > 255) {
			throw new RuntimeException('Kea supplied invalid lease timing or state.');
		}
		$expiration = $lifetime === 4294967295 ? null : $start + $lifetime;
		$identifier = null;
		$description = null;
		foreach ($reservations as $entry) {
			if (($entry['ip-address'] ?? null) !== $row['ip-address']) continue;
			if ($mac !== null && $mac === ($entry['hw-address'] ?? null)) {
				$identifier = ['mac'=>$mac];
			} elseif ($client !== null && $client === ($entry['client-id'] ?? null)) {
				$identifier = ['clientId'=>$client];
			}
			if ($identifier !== null) {
				$text = $entry['user-context']['description'] ?? null;
				$description = is_string($text) && $text !== '' && TextFormat::PrintableLine->accepts($text) ? $text : null;
				break;
			}
		}
		return ['address'=>$row['ip-address'], 'mac'=>$mac, 'clientId'=>$client, 'hostname'=>$host, 'description'=>$description, 'starts'=>$start, 'expires'=>$expiration,
			'state'=>match ($state) {0 => $expiration !== null && $expiration <= $now ? 'expired' : 'active',
				1 => 'declined', 2 => 'reclaimed', 3 => 'released', default => 'unknown'},
			'reserved'=>$identifier !== null] + ($includeReservation && $identifier !== null ? ['reservation'=>$identifier] : []);
	}
}
