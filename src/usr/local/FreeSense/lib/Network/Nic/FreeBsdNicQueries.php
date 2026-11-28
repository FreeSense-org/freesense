<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Network\Nic;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceAssignment;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\PfFacts;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\ProcessLookup;
use RuntimeException;

/* One request's optional FreeBSD reads. Failure or absence leaves readings unknown. */
final class FreeBsdNicQueries {
	/** Helper counter name => the key the status views use. */
	private const array COUNTERS = ['in_packets' => 'inpkts', 'in_errors' => 'inerrs', 'in_bytes' => 'inbytes',
		'out_packets' => 'outpkts', 'out_errors' => 'outerrs', 'out_bytes' => 'outbytes', 'collisions' => 'collisions',
		'in_drops' => 'iqdrops', 'out_drops' => 'oqdrops'];

	private array $adapters = [];

	/** Interface counters, driver trees, processes and packet filter counters all come from the native helper. */
	public function __construct(private readonly SystemFacts $facts = new SystemInfo(), private readonly ProcessFacts $processes = new SystemInfo(),
		private readonly NetworkFacts $network = new SystemInfo(), private readonly PfFacts $pf = new SystemInfo()) {}

	/** One link-layer row per device, from the kernel counters; a counter the kernel does not report is left out. */
	public function interfaceTraffic(): array {
		try {
			$rows = $this->facts->interfaces();
		} catch (RuntimeException) {
			return [];
		}
		$results = [];
		foreach ($rows as $row) {
			if (!is_array($row) || !is_string($row['name'] ?? null)) {
				continue;
			}
			$counters = is_array($row['counters'] ?? null) ? $row['counters'] : [];
			foreach (self::COUNTERS as $field => $key) {
				if (is_int($counters[$field] ?? null) && $counters[$field] >= 0) {
					$results[$row['name']][$key] = $counters[$field];
				}
			}
		}
		return $results;
	}

	public function adapter(string $device): ?AdapterReadings {
		if (array_key_exists($device, $this->adapters)) {
			return $this->adapters[$device];
		}
		if (strlen($device) > 15 || !preg_match('/^([a-z][a-z0-9_]*?)(\d+)$/D', $device, $parts)) {
			return null;
		}
		$prefix = "dev.{$parts[1]}.{$parts[2]}";
		try {
			$tree = $this->facts->sysctlTree($prefix);
		} catch (RuntimeException) {
			$tree = [];
		}
		return $this->adapters[$device] = AdapterReadings::parse($prefix, $parts[1], $tree);
	}

	public function details(InterfaceAssignment $assignment, array $entry): array {
		$device = $assignment->device;
		if (!SnapshotCollector::validDevice($device)) {
			return [];
		}
		$out = [];
		try {
			$out = self::pfCounters($this->pf->pfInterfaces($device), $device);
		} catch (RuntimeException | \InvalidArgumentException) {
			// An unreadable packet filter, or a name it does not list, leaves its counters unknown.
		}
		$out['adapter_counters'] = $this->adapter($assignment->port ?: $device)?->counters ?? [];
		if ($assignment->ipv4Mode === 'dhcp') {
			try {
				// pgrep -x matched the whole title: "dhclient: <device>".
				$running = (new ProcessLookup($this->processes))->find(['args' => '/^dhclient: ' . preg_quote($device, '/') . '$/D']) !== [];
				$out['dhcplink'] = $running ? 'up' : 'down';
			} catch (RuntimeException) {
				// An unreadable process list leaves the link unknown.
			}
		}
		if ($entry['kind'] === 'wireless' && $entry['link']['state'] === 'up') {
			try {
				foreach ($this->network->wlanStations($device) as $station) {
					if (is_string($station['mac'] ?? null) && isset($station['rate'], $station['rssi'])) {
						[$out['bssid'], $out['rate'], $out['rssi']] = [$station['mac'], (string)$station['rate'], (string)$station['rssi']];
					}
				}
			} catch (RuntimeException) {
				// An unreadable station list leaves the readings unknown.
			}
		}
		if ($assignment->ipv4Mode === 'pppoe') {
			$out['pppoelink'] = $entry['link']['state'] === 'up' ? 'up' : 'down';
		}
		return $out;
	}

	/**
	 * Packet and byte counts of the device, summed over both families; a count missing in either family is left out.
	 * @param list<array<string,mixed>> $rows
	 */
	private static function pfCounters(array $rows, string $device): array {
		$families = [];
		foreach ($rows as $row) {
			if (($row['name'] ?? null) !== $device || !is_array($row['stats'] ?? null)) {
				continue;
			}
			foreach (['4', '6'] as $family) {
				foreach (['in', 'out'] as $direction) {
					foreach (['pass', 'block'] as $action) {
						$cell = $row['stats'][$family][$direction . $action] ?? null;
						if (is_array($cell) && is_int($cell['packets'] ?? null) && is_int($cell['bytes'] ?? null)) {
							$families[$family][$direction . 'pkts' . $action] = $cell['packets'];
							$families[$family][$direction . 'bytes' . $action] = $cell['bytes'];
						}
					}
				}
			}
		}
		$totals = [];
		foreach ($families[4] ?? [] as $name => $count) {
			if (isset($families[6][$name])) {
				$totals[$name] = $count + $families[6][$name];
			}
		}
		return $totals;
	}
}
