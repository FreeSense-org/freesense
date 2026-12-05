<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\Diagnostics\DiagnosticSnapshot;
use FreeSense\Http\FormError;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ScalarInput;
use Closure;
use FreeSense\Dhcp\LeasePage;
use FreeSense\Dhcp\ServerService;
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\TextFormat;

final class DhcpLeaseView {
	public const string PAGE = '/status/dhcp-leases';
	public const string PATH = '/api/v1' . self::PAGE;

	private const array FIELDS = [
		'after' => ['type'=>'string', 'format'=>'ipv4Unicast', 'required'=>false, 'maxBytes'=>15],
		'limit' => ['type'=>'integer', 'required'=>false, 'min'=>1, 'max'=>LeasePage::MAX_ROWS, 'default'=>LeasePage::DEFAULT_ROWS],
	];

	public static function descriptor(): array {
		return ['path'=>self::PATH, 'encoding'=>'json', 'interfaces'=>(object)[], 'fields'=>self::FIELDS];
	}

	/**
	 * @param ?Closure(): array<string,string> $neighbours the live ARP cache as address => lower-case MAC; null uses the kernel
	 *        (only when the lease reader is the real one), so a test of the page never reads the host
	 */
	public static function snapshot(string $uri, ?Closure $read = null, ?Closure $neighbours = null): ManagementResponse {
		$neighbours ??= $read === null ? self::arpCache(...) : null;
		$page = $read ?? self::privatePage(...);
		return DiagnosticSnapshot::read($uri, self::FIELDS, static fn(array $input): array => ScalarInput::query($input, self::FIELDS),
			static fn(array $values): array => self::withOnline($page($values), $neighbours),
			'dhcp_leases_unavailable', 'The private DHCPv4 lease snapshot is unavailable. Refresh after checking the service.');
	}

	/** The 1.2 online/offline column: a lease is online when the ARP cache holds its address with the hardware address of the lease. */
	private static function withOnline(array $page, ?Closure $neighbours): array {
		try {
			$cache = $neighbours === null || ($page['leases'] ?? []) === [] ? null : $neighbours();
		} catch (\Throwable) {
			$cache = null;
		}
		foreach ($page['leases'] ?? [] as $index => $lease) {
			$mac = $lease['mac'] ?? null;
			$page['leases'][$index]['online'] = $cache === null || $lease['state'] !== 'active' ? null
				: ($mac !== null && ($cache[$lease['address']] ?? null) === strtolower($mac));
		}
		return $page;
	}

	private static function arpCache(): array {
		$cache = [];
		foreach ((new \FreeSense\Network\Diagnostics\NeighborTable('arp'))->entries() as $row) {
			if ($row['mac'] !== null) $cache[$row['ip']] = $row['mac'];
		}
		return $cache;
	}

	/** Read a single exact address through the existing bounded, generation-checked lease reader. */
	public static function mappingSeed(string $address, ?Closure $read = null): array {
		$row = self::exact($address,$read,false);
		if (($row['reserved'] ?? true) || !is_string($row['mac'] ?? null)
			|| !TextFormat::DhcpMac->accepts($row['mac'])) {
			throw new FormError(404,'lease_unavailable','This dynamic lease is unavailable for a static mapping.');
		}
		$seed = ['mac'=>$row['mac']];
		if (is_string($row['hostname'] ?? null) && TextFormat::Hostname->accepts($row['hostname'])) $seed['hostname'] = $row['hostname'];
		return $seed;
	}

	/** Bind a saved mapping to the exact confirmed reservation, including client-ID reservations. */
	public static function reservedMapping(string $address, array $mappings, ?Closure $read = null): array {
		$row = self::exact($address,$read,true);
		$identifier = $row['reservation'] ?? null;
		if (($row['reserved'] ?? false) && is_array($identifier) && count($identifier) === 1) {
			$key = array_key_first($identifier);
			foreach ($mappings as $mapping) {
				if (($mapping['address'] ?? null) !== $address) continue;
				$effective = isset($mapping['mac']) ? 'mac' : 'clientId';
				if ($key === $effective && ($mapping[$key] ?? null) === $identifier[$key]) return $mapping;
			}
		}
		throw new FormError(404,'reservation_unavailable','The live reservation no longer matches a saved static mapping.');
	}

	private static function exact(string $address, ?Closure $read, bool $includeReservation): ?array {
		if (!TextFormat::Ipv4Unicast->accepts($address)) {
			throw new FormError(422,'invalid_lease','Select a valid DHCPv4 lease address.');
		}
		$previous = long2ip(ip2long($address)-1);
		$page = ($read ?? self::privatePage(...))(['after'=>$previous,'limit'=>1,'includeReservation'=>$includeReservation]);
		$row = $page['leases'][0] ?? null;
		return ($row['address'] ?? null) === $address ? $row : null;
	}

	private static function privatePage(array $values): array {
		$directory = getenv('FREESENSE_DHCP4_DIR') ?: '/var/db/freesense-dhcp4';
		if (!file_exists($directory) && !is_link($directory)) {
			return ['state'=>'stopped', 'leases'=>[], 'next'=>null];
		}
		$state = new PrivateServiceState($directory);
		return $state->exclusive(static function () use ($state, $values): array {
			$service = new ServerService($state);
			$page = $service->leases($values['after'] ?? null, $values['limit'] ?? LeasePage::DEFAULT_ROWS, $values['includeReservation'] ?? false);
			// The Pools and High availability panels belong to the first page only.
			return ($values['after'] ?? null) === null && $page['state'] === 'running' ? $page + $service->summary() : $page;
		});
	}
}
