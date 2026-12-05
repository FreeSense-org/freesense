<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Network\IpLiteral;

/**
 * Per-host bandwidth from two samples of the flow counters. A flow that was in the first sample counts the bytes added since; a flow
 * that is new counts everything it has (it began inside the interval); a counter that went back means the flow was replaced and
 * counts from zero. Bytes of flows that ended inside the interval are not seen, so the figure is a floor. Pure.
 */
final class HostRates {
	/** Hosts kept per list, and interfaces kept next to the total, so the stored result stays bounded. */
	public const int MAX_HOSTS = 100;
	public const int MAX_DEVICES = 32;
	/** A first sample older than this is too stale to difference: new flows would carry their whole history. */
	public const int MAX_ELAPSED = 60;
	private const array LOCAL = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', 'fc00::/7', 'fe80::/10'];

	/**
	 * @param list<array{key:string,interface:string,source:string,destination:string,sent:int,received:int}> $states
	 * @return array<string,array{int,int}> flow key => [sent, received]
	 */
	public static function counters(array $states): array {
		$counters = [];
		foreach ($states as $state) {
			$counters[$state['key']] = [$state['sent'], $state['received']];
		}
		return $counters;
	}

	/**
	 * @param array<string,array{int,int}> $previous counters of the earlier sample
	 * @param list<array{key:string,interface:string,source:string,destination:string,sent:int,received:int}> $states the current flows
	 * @return array{all:list<array{address:string,in:int,out:int}>,devices:array<string,list<array{address:string,in:int,out:int}>>}|null
	 *         per host the bytes per second it received (`in`) and sent (`out`), busiest first; null when the interval is unusable
	 */
	public static function rates(array $previous, float $elapsed, array $states, bool $previousTruncated = false): ?array {
		if ($elapsed <= 0.0 || $elapsed > self::MAX_ELAPSED) {
			return null;
		}
		$all = [];
		$devices = [];
		$omittedDevices = false;
		foreach ($states as $state) {
			// A truncated baseline can omit existing long-lived flows. Their lifetime counters are not interval deltas.
			if ($previousTruncated && !isset($previous[$state['key']])) {
				continue;
			}
			$before = $previous[$state['key']] ?? [0, 0];
			$sent = $state['sent'] >= $before[0] ? $state['sent'] - $before[0] : $state['sent'];
			$received = $state['received'] >= $before[1] ? $state['received'] - $before[1] : $state['received'];
			if ($sent === 0 && $received === 0) {
				continue;
			}
			$device = $state['interface'];
			if (!isset($devices[$device]) && count($devices) >= self::MAX_DEVICES) {
				$device = null;
				$omittedDevices = true;
			}
			foreach ([[$state['source'], $received, $sent], [$state['destination'], $sent, $received]] as [$host, $in, $out]) {
				self::add($all, $host, $in, $out);
				if ($device !== null) {
					self::add($devices[$device], $host, $in, $out);
				}
			}
		}
		ksort($devices, SORT_STRING);
		$views = [];
		$allRows = self::top($all, $elapsed, '', $views);
		foreach ($devices as $name => &$hosts) {
			$hosts = self::top($hosts, $elapsed, $name, $views);
		}
		unset($hosts);
		return ['all' => $allRows, 'devices' => $devices, 'views' => $views, 'omittedDevices' => $omittedDevices];
	}

	/** @param array<string,array{int,int}>|null $hosts */
	private static function add(?array &$hosts, string $address, int $in, int $out): void {
		$hosts[$address] ??= [0, 0];
		$hosts[$address][0] += $in;
		$hosts[$address][1] += $out;
	}

	/** @param array<string,array{int,int}> $hosts @return list<array{address:string,in:int,out:int}> */
	private static function top(array $hosts, float $elapsed, string $device, array &$views): array {
		$rows = [];
		foreach ($hosts as $address => [$in, $out]) {
			$rows[] = ['address' => (string)$address, 'in' => (int)round($in / $elapsed), 'out' => (int)round($out / $elapsed)];
		}
		if (count($rows) > self::MAX_HOSTS) {
			// Precompute each requested ranking before the shared cache drops hosts.
			foreach (['all', 'local'] as $filter) {
				$selected = $filter === 'all' ? $rows : array_values(array_filter($rows, static fn(array $r): bool => self::isLocal($r['address'])));
				$view = ['matched' => count($selected), 'totals' => []];
				foreach (['in', 'out'] as $sort) {
					$view['totals'][$sort] = array_sum(array_column($selected, $sort));
					usort($selected, static fn(array $a, array $b): int => $b[$sort] <=> $a[$sort] ?: strcmp($a['address'], $b['address']));
					$view[$sort] = array_slice($selected, 0, self::MAX_HOSTS);
				}
				$views[$device][$filter] = $view;
			}
		}
		usort($rows, static fn(array $a, array $b): int => [$b['in'] + $b['out'], $a['address']] <=> [$a['in'] + $a['out'], $b['address']]);
		return array_slice($rows, 0, self::MAX_HOSTS);
	}

	/** Whether the address is one of the private or link-local ranges: the hosts the 1.2 "local" filter kept. */
	public static function isLocal(string $address): bool {
		$host = IpLiteral::parse($address);
		if ($host === null || $host->prefix !== null) {
			return false;
		}
		foreach (self::LOCAL as $range) {
			if ($host->overlaps(IpLiteral::parse($range))) {
				return true;
			}
		}
		return false;
	}
}
