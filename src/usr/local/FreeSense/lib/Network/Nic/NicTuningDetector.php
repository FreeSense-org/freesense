<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** Pure detection from the `dev.<driver>.<unit>` sysctl tree (ported from the pinned nic_tuning.inc). */
final class NicTuningDetector {
	/** "ix10" => ['driver' => 'ix', 'unit' => '10']; null for VLANs and other names. */
	public static function split(string $device): ?array {
		return preg_match('/^([a-z][a-z0-9_]*?)([0-9]+)$/D', $device, $m) ? ['driver' => $m[1], 'unit' => $m[2]] : null;
	}

	/**
	 * The `sysctlTree()` of dev.<driver>.<unit> keyed by the rest of each name. Values are text: integers as digits and
	 * a per-ring list as "0,0,0".
	 * @param array<string,int|string|list<int>> $tree
	 * @return array<string,string>
	 */
	public static function parseSysctl(string $prefix, array $tree): array {
		$nodes = [];
		$start = $prefix . '.';
		$length = strlen($start);
		foreach ($tree as $name => $value) {
			$name = (string)$name;
			if (strncmp($name, $start, $length) === 0 && strlen($name) > $length) {
				$nodes[substr($name, $length)] = is_array($value) ? implode(',', $value) : (string)$value;
			}
		}
		return $nodes;
	}

	/** PCI ids from a %pnpinfo string, four lower-case hex digits (virtio pads to eight). */
	public static function parsePnp(string $pnpinfo): array {
		$ids = [];
		foreach (['vendor', 'device', 'subvendor', 'subdevice'] as $key) {
			if (preg_match('/(?:^|\s)' . $key . '=0x([0-9a-f]+)(?:\s|$)/i', $pnpinfo, $m)) {
				$ids[$key] = sprintf('%04x', hexdec($m[1]) & 0xffff);
			}
		}
		return $ids;
	}

	/** @return list<int> queue numbers below iflib (rxq0, rxq1, ...) for one direction */
	private static function queueIds(array $nodes, string $direction): array {
		$ids = [];
		foreach (array_keys($nodes) as $name) {
			if (preg_match('/^iflib\.' . $direction . 'q([0-9]+)\./', (string)$name, $m)) {
				$ids[(int)$m[1]] = true;
			}
		}
		ksort($ids);
		return array_keys($ids);
	}

	private static function queueSum(array $nodes, string $direction, string $counter): ?int {
		$sum = null;
		foreach (self::queueIds($nodes, $direction) as $id) {
			$value = $nodes["iflib.{$direction}q{$id}.{$counter}"] ?? null;
			if ($value !== null && is_numeric($value)) {
				$sum = ($sum ?? 0) + (int)$value;
			}
		}
		return $sum;
	}

	/**
	 * A control is present when its OID exists. A descriptor control is only offered when its value is
	 * one number: a per-ring list ("0,0,0") cannot be expressed by a single value.
	 */
	public static function detect(string $device, array $nodes): NicDriverReadings {
		$split = self::split($device);
		$driver = trim($nodes['%driver'] ?? '') ?: ($split['driver'] ?? '');
		$rxqs = self::queueIds($nodes, 'rx');
		$cpus = [];
		foreach ($rxqs as $id) {
			if (isset($nodes["iflib.rxq{$id}.cpu"]) && ctype_digit(trim($nodes["iflib.rxq{$id}.cpu"]))) {
				$cpus[$id] = (int)trim($nodes["iflib.rxq{$id}.cpu"]);
			}
		}
		$controls = [];
		foreach (TuningControl::cases() as $control) {
			if (!isset($nodes[$control->mib()])) {
				continue;
			}
			$value = trim($nodes[$control->mib()]);
			if ($value === '' || strlen($value) > 12 || str_contains($value, "\n")
				|| ($control->kind() !== 'choice' && !preg_match('/^[0-9]+$/D', $value))) {
				continue;
			}
			$controls[$control->value] = $value;
		}
		$counters = [];
		foreach ([
			'tx_ring_drops' => self::queueSum($nodes, 'tx', 'r_drops'),
			'tx_no_descriptors' => self::queueSum($nodes, 'tx', 'no_desc_avail'),
			'tx_watchdog' => isset($nodes['iflib.tx_watchdog_events']) ? (int)$nodes['iflib.tx_watchdog_events'] : null,
			'dropped' => isset($nodes['dropped']) ? (int)$nodes['dropped'] : null,
			'rx_overruns' => isset($nodes['rx_overruns']) ? (int)$nodes['rx_overruns'] : null,
			'rx_missed' => isset($nodes['mac_stats.missed_packets']) ? (int)$nodes['mac_stats.missed_packets'] : null,
			'rx_no_buffers' => isset($nodes['mac_stats.recv_no_buff']) ? (int)$nodes['mac_stats.recv_no_buff'] : null,
		] as $name => $value) {
			if ($value !== null) {
				$counters[$name] = $value;
			}
		}
		$tuning = new DetectedTuning(
			$driver, $nodes !== [], isset($nodes['iflib.override_nrxqs']), $controls,
			count($rxqs), count(self::queueIds($nodes, 'tx')), self::parsePnp($nodes['%pnpinfo'] ?? ''),
			$counters, $cpus,
			isset($nodes['iflib.allocated_msix_vectors']) ? (int)$nodes['iflib.allocated_msix_vectors'] : null,
		);
		return new NicDriverReadings($tuning, trim($nodes['%desc'] ?? ''), trim($nodes['%location'] ?? ''), trim($nodes['iflib.driver_version'] ?? ''));
	}

	/** Advice for one adapter as sentences: driver quirks and queue layout. $vmGuest is kern.vm_guest ("none" on bare metal). */
	public static function notes(DetectedTuning $detected, int $cpuCount, string $vmGuest): array {
		$notes = [];
		switch ($detected->driver) {
			case 're':
				$notes[] = 'Realtek 1 Gbit/s adapters are known for unstable offloads in the base driver: if you see drops or corruption, turn checksum offload off.';
				break;
			case 'rge':
				$notes[] = 'The Realtek 2.5/5/10 Gbit/s driver is new in FreeBSD 16. Leave its offloads at the profile default until it has matured.';
				break;
			case 'cxl':
			case 'cc':
			case 'vcxl':
				$notes[] = 'Chelsio: TCP offload (TOE) is never enabled here, because offloaded connections bypass the firewall.';
				break;
			case 'ice':
				$notes[] = 'Intel E800 adapters need their DDP package; without it the driver runs in Safe Mode with one queue (check the boot log).';
				break;
			case 'vtnet':
			case 'hn':
				$notes[] = 'ALTQ traffic shaping on this driver turns multiqueue off (Profile view, needs a reboot).';
				break;
		}
		if ($detected->driver === 'vmx' && ($detected->msix ?? 2) <= 1 && $vmGuest === 'vmware') {
			$notes[] = 'Only one interrupt vector: VMware multiqueue needs the loader tunable hw.pci.honor_msi_blacklist="0".';
		}
		if ($detected->iflib && $detected->rxqs === 1 && $cpuCount > 1 && ($detected->msix ?? 0) > 1) {
			$notes[] = sprintf('One receive queue on a %d-CPU system: all traffic from this adapter is handled by one CPU.', $cpuCount);
		}
		return $notes;
	}
}
