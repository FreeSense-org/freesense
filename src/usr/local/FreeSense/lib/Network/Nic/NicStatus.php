<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Network\Nic;

use FreeSense\Network\Dhcp6\Dhcp6Lease;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceAssignment;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\Interfaces\StfTunnel;
use FreeSense\Network\Ppp\PppLink;
use Closure;

/* Read-only assigned-interface service shared by dashboard and REST callers. */
final readonly class NicStatus {
	/**
	 * @param array<string, InterfaceAssignment> $assignments In configured order.
	 * @param Closure(array, InterfaceSnapshot): array $metadata Bulk hardware, vendor, gateway and driver statistics.
	 * @param Closure(InterfaceAssignment, array): array $diagnostics Per-interface PF, adapter and session readings.
	 */
	public function __construct(
		private array $assignments,
		private SnapshotCollector $collector,
		private Closure $metadata,
		private Closure $diagnostics,
		private ?Dhcp6Lease $leases = null,
	) {}

	/** @return list<string> the roles of the enabled interfaces, in configured order */
	public function names(): array {
		return array_keys($this->assignments);
	}

	public function listing(array $only = [], ?InterfaceSnapshot $snapshot = null): array {
		$selected = $only === [] ? $this->assignments : array_intersect_key($this->assignments, array_flip($only));
		if ($selected === []) {
			return [];
		}
		$snapshot ??= $this->collector->collect();
		$observed = ($this->metadata)($selected, $snapshot);
		$result = [];
		foreach ($selected as $assignment) {
			$result[] = $assignment->status($snapshot, $observed['stats'][$assignment->device] ?? [],
				$observed['hardware'] ?? [], $observed['vendors'] ?? [], $observed['gateway'][$assignment->name] ?? [])
				+ ['dhcp6' => self::dhcp6($assignment, $this->leases), 'ppp' => self::ppp($assignment)];
		}
		return $result;
	}

	/** D4: the PPP link of a PPPoE/PPTP/L2TP/PPP interface (pinned Status > Interfaces: link, uptime, cumulative uptime); null otherwise. */
	private static function ppp(InterfaceAssignment $assignment): ?array {
		if (!in_array($assignment->ipv4Mode, PppLink::MODES, true)) {
			return null;
		}
		return ['mode' => $assignment->ipv4Mode] + PppLink::uptime($assignment->device);
	}

	/**
	 * The DHCPv6 client's last report for a DHCPv6, SLAAC or tracking interface (delegated prefix, DHCPv6 address, name
	 * servers, router), from the world-readable hook record; null for other IPv6 types.
	 */
	private static function dhcp6(InterfaceAssignment $assignment, ?Dhcp6Lease $leases): ?array {
		if (in_array($assignment->ipv6Mode, StfTunnel::TYPES, true)) {
			// 6rd/6to4: the stf tunnel's prefix and border relay (null until the tunnel is up).
			$state = (new StfTunnel(directory: ($leases ?? new Dhcp6Lease())->directory))->state($assignment->name);
			return ['mode' => $assignment->ipv6Mode, 'state' => $state === null ? 'waiting' : 'up', 'addresses' => [],
				'prefixes' => $state === null ? [] : [$state['address'] . '/' . $state['prefix']], 'delegated' => null, 'dns' => [],
				'router' => $state['router'] ?? null, 'updated' => null];
		}
		if (!in_array($assignment->ipv6Mode, ['dhcp6', 'slaac', 'track6'], true)) {
			return null;
		}
		$lease = ($leases ?? new Dhcp6Lease())->read($assignment->device);
		return ['mode' => $assignment->ipv6Mode, 'state' => $lease === null ? 'waiting' : strtolower($lease['reason']),
			'addresses' => $lease['addresses'] ?? [], 'prefixes' => $lease['prefixes'] ?? [], 'delegated' => $lease['delegated'] ?? null,
			'dns' => $lease['dns'] ?? [], 'router' => $lease['router'] ?? null, 'updated' => $lease['time'] ?? null];
	}

	public function detail(string $name): ?array {
		$assignment = $this->assignments[$name] ?? null;
		if ($assignment === null) {
			return null;
		}
		$entry = $this->listing([$name])[0];
		$port = $assignment->port ?: $assignment->device;
		$verbose = $this->collector->collect($port)->devices[$port] ?? [];
		$extra = ($this->diagnostics)($assignment, $entry);
		$pf = [];
		foreach (['pass', 'block'] as $action) {
			foreach (['bytes' => 'bytes', 'packets' => 'pkts'] as $label => $counter) {
				foreach (['in', 'out'] as $direction) {
					$key = $direction . $counter . $action;
					$pf["{$direction}_{$label}_{$action}"] = isset($extra[$key]) ? (int)$extra[$key] : null;
				}
			}
		}
		$cell = [];
		foreach ($extra as $key => $value) {
			if (str_starts_with($key, 'cell_')) {
				$cell[substr($key, 5)] = (string)$value;
			}
		}
		$ppp = null;
		if (isset($extra['ppp_uptime']) || isset($extra['pppoelink'])) {
			$ppp = ['link' => (string)($extra['pppoelink'] ?? $extra['pptplink'] ?? $extra['l2tplink'] ?? $extra['ppplink'] ?? ''),
				'uptime' => (string)($extra['ppp_uptime'] ?? '')];
		}
		return $entry + [
			'sfp' => $verbose['sfp'] ?? null,
			'wireless' => $entry['kind'] === 'wireless' ? [
				'ssid' => (string)($verbose['ssid'] ?? $extra['ssid'] ?? ''),
				'channel' => $verbose['channel'] ?? (isset($extra['channel']) ? (int)$extra['channel'] : null),
				'bssid' => (string)($extra['bssid'] ?? ''), 'rate' => (string)($extra['rate'] ?? ''), 'rssi' => (string)($extra['rssi'] ?? ''),
			] : null,
			'pf' => $pf, 'adapter_counters' => $extra['adapter_counters'] ?? [], 'ppp' => $ppp,
			'cellular' => $cell ?: null, 'dhcp_running' => isset($extra['dhcplink']) ? $extra['dhcplink'] === 'up' : null,
		];
	}
}
