<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Network\Nic;

use FreeSense\Network\Nic\NicTuningDetector;

/* Identity and counters read from one adapter's FreeBSD sysctl tree. */
final readonly class AdapterReadings {
	private function __construct(public array $hardware, public array $counters) {}

	/** @param array<string,int|string|list<int>> $tree `sysctlTree()` of dev.<driver>.<unit> */
	public static function parse(string $prefix, string $driver, array $tree): ?self {
		$nodes = [];
		$queues = ['rx' => [], 'tx' => []];
		$queueCounters = [];
		foreach (NicTuningDetector::parseSysctl($prefix, $tree) as $key => $value) {
			$value = trim($value);
			$nodes[$key] = $value;
			if (preg_match('/^iflib\.(rx|tx)q(\d+)\.(.+)$/D', $key, $queue)) {
				$queues[$queue[1]][$queue[2]] = true;
				if ($queue[1] === 'tx' && is_numeric($value)) {
					$key = match ($queue[3]) {
						'r_drops' => 'tx_ring_drops', 'no_desc_avail' => 'tx_no_descriptors', default => null,
					};
					if ($key !== null) {
						$queueCounters[$key] = ($queueCounters[$key] ?? 0) + (int)$value;
					}
				}
			}
		}
		if ($nodes === []) {
			return null;
		}
		$pci = [];
		foreach (['vendor', 'device', 'subvendor', 'subdevice'] as $field) {
			if (preg_match('/(?:^|\s)' . $field . '=0x([[:xdigit:]]+)(?:\s|$)/i', $nodes['%pnpinfo'] ?? '', $match)) {
				$pci[$field] = str_pad(strtolower(substr($match[1], -4)), 4, '0', STR_PAD_LEFT);
			}
		}
		$counters = [];
		foreach (['tx_ring_drops', 'tx_no_descriptors'] as $field) {
			if (isset($queueCounters[$field])) {
				$counters[$field] = $queueCounters[$field];
			}
		}
		foreach (['tx_watchdog' => 'iflib.tx_watchdog_events', 'dropped' => 'dropped', 'rx_overruns' => 'rx_overruns',
			'rx_missed' => 'mac_stats.missed_packets', 'rx_no_buffers' => 'mac_stats.recv_no_buff'] as $name => $key) {
			if (isset($nodes[$key]) && is_numeric($nodes[$key])) {
				$counters[$name] = (int)$nodes[$key];
			}
		}
		return new self(['driver' => $nodes['%driver'] ?? $driver, 'desc' => $nodes['%desc'] ?? '',
			'pci' => $pci, 'location' => $nodes['%location'] ?? '',
			'msix' => isset($nodes['iflib.allocated_msix_vectors']) ? (int)$nodes['iflib.allocated_msix_vectors'] : null,
			'rx_queues' => count($queues['rx']), 'tx_queues' => count($queues['tx'])], $counters);
	}
}
