<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Firewall\PfEndpoint;

/**
 * Count the captured states by address, destination and pair (the pinned States Summary), from the shared bounded state reader.
 * NAT states count under their internal address: an outbound NAT state uses the original endpoint, an inbound one the displayed endpoint.
 */
final readonly class StatesSummary {
	public const int MAX_RESPONSE = 524288;
	private const int PORTS_SHOWN = 20;

	public function __construct(private StateTable $states = new StateTable()) {}

	/** @return array{address:string,port:?string} */
	private static function side(string $endpoint): array {
		[$address, $port] = PfEndpoint::split($endpoint);
		return ['address' => $address, 'port' => $port];
	}

	private static function add(array &$table, string $key, string $protocol, ?string $sourcePort, ?string $destinationPort): void {
		$entry = &$table[$key];
		$entry['states'] = ($entry['states'] ?? 0) + 1;
		$entry['protocols'][$protocol]['states'] = ($entry['protocols'][$protocol]['states'] ?? 0) + 1;
		foreach (['source' => $sourcePort, 'destination' => $destinationPort] as $side => $port) {
			if ($port !== null && $port !== '0') {
				$entry['protocols'][$protocol]['ports'][$side][$port] = ($entry['protocols'][$protocol]['ports'][$side][$port] ?? 0) + 1;
			}
		}
	}

	/** Fold one parsed state record into the four tables. */
	public static function fold(array &$tables, array $row): void {
		$nat = $row['direction'] === 'out' && $row['original_source'] !== null;
		$source = self::side($nat ? ($row['original_source'] ?? $row['source']) : $row['source']);
		$destination = self::side($nat ? ($row['original_destination'] ?? $row['destination']) : $row['destination']);
		$protocol = $row['protocol'];
		self::add($tables['source'], $source['address'], $protocol, $source['port'], $destination['port']);
		self::add($tables['destination'], $destination['address'], $protocol, $source['port'], $destination['port']);
		self::add($tables['pair'], $source['address'] . ' → ' . $destination['address'], $protocol, $source['port'], $destination['port']);
		self::add($tables['total'], $source['address'], $protocol, $source['port'], $destination['port']);
		self::add($tables['total'], $destination['address'], $protocol, $source['port'], $destination['port']);
	}

	private static function protocolRows(array $protocols): array {
		$rows = [];
		foreach ($protocols as $protocol => $info) {
			$entry = ['protocol' => $protocol, 'states' => $info['states']];
			foreach (['source', 'destination'] as $side) {
				$ports = $info['ports'][$side] ?? [];
				arsort($ports);
				$entry[$side . 'Distinct'] = count($ports);
				$entry[$side . 'Ports'] = [];
				foreach (array_slice($ports, 0, self::PORTS_SHOWN, true) as $port => $count) {
					$service = @getservbyport((int)$port, in_array($protocol, ['tcp', 'udp'], true) ? $protocol : 'tcp');
					$entry[$side . 'Ports'][] = ['port' => (string)$port, 'count' => $count, 'service' => $service === false ? null : $service];
				}
			}
			$rows[] = $entry;
		}
		return $rows;
	}

	private static function key(string $address): string {
		[$left, $right] = array_pad(explode(' → ', $address, 2), 2, '');
		return PfEndpoint::key($left) . "\0" . PfEndpoint::key($right);
	}

	public function read(StatesSummaryFilter $filter): array {
		$tables = ['source' => [], 'destination' => [], 'total' => [], 'pair' => []];
		$scan = $this->states->read(StateFilter::fromInput([]), static function (array $row) use (&$tables): void {
			self::fold($tables, $row);
		});
		$table = $tables[$filter->view];
		$counts = ['sources' => count($tables['source']), 'destinations' => count($tables['destination']), 'pairs' => count($tables['pair'])];
		if ($filter->search !== '') {
			$table = array_filter($table, static fn(array $entry, string $address): bool => str_contains(strtolower($address), $filter->search)
				|| array_reduce(array_keys($entry['protocols']), static fn(bool $found, string $protocol): bool => $found || str_contains($protocol, $filter->search), false),
				ARRAY_FILTER_USE_BOTH);
		}
		$addresses = array_keys($table);
		if ($filter->sort === 'states') {
			usort($addresses, static fn(string $a, string $b): int => $table[$b]['states'] <=> $table[$a]['states'] ?: strcmp($a, $b));
		} else {
			usort($addresses, static fn(string $a, string $b): int => strcmp(self::key((string)$a), self::key((string)$b)));
		}
		$rows = [];
		$size = 512;
		$reasons = $scan['reasons'];
		foreach (array_slice($addresses, 0, $filter->limit) as $address) {
			$row = ['address' => (string)$address, 'states' => $table[$address]['states'], 'protocols' => self::protocolRows($table[$address]['protocols'])];
			$size += strlen(json_encode($row, JSON_THROW_ON_ERROR)) + 1;
			if ($size > self::MAX_RESPONSE) {
				$reasons[] = 'response';
				break;
			}
			$rows[] = $row;
		}
		if (count($addresses) > $filter->limit) $reasons[] = 'rows';
		return ['view' => $filter->view, 'rows' => $rows, 'states' => $scan['scanned'], 'total' => $scan['total'], 'matched' => count($addresses),
			'sources' => $counts['sources'], 'destinations' => $counts['destinations'], 'pairs' => $counts['pairs'],
			'truncated' => $reasons !== [], 'reasons' => array_values(array_unique($reasons))];
	}
}
