<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Firewall\PfNumber;
use RuntimeException;

/**
 * Shape the typed packet filter facts (status, limits, timeouts, interfaces) like the pfctl statistics screens.
 * Pure: the counters stay raw and every per-second rate is derived as pfctl derived it, from the counter and the uptime.
 */
final class PfInfo {
	private const array DEBUG = ['None', 'Urgent', 'Misc', 'Loud'];
	/** The name each counter has on the screen; the helper uses hyphenated names throughout. */
	private const array LIMIT_COUNTERS = ['max-states-per-rule' => 'max states per rule', 'max-src-states' => 'max-src-states', 'max-src-nodes' => 'max-src-nodes',
		'max-src-conn' => 'max-src-conn', 'max-src-conn-rate' => 'max-src-conn-rate', 'overload-table-insertion' => 'overload table insertion',
		'overload-flush-states' => 'overload flush states', 'synfloods-detected' => 'synfloods detected', 'syncookies-sent' => 'syncookies sent',
		'syncookies-validated' => 'syncookies validated'];
	private const array TABLE_COUNTERS = ['searches', 'inserts', 'removals'];

	/**
	 * @param array<string,mixed> $status the pf-status fact
	 * @return array{facts:array<string,string>,counters:list<array{section:string,name:string,value:string,rate:string}>}
	 */
	public static function fromStatus(array $status, int $now): array {
		$since = self::number($status, 'since');
		$runtime = $since > 0 ? max(0, $now - $since) : 0;
		$running = ($status['running'] ?? null) === true;
		$text = $running ? 'Enabled' : 'Disabled';
		if ($since > 0) {
			$text .= sprintf(' for %d days %02d:%02d:%02d', intdiv($runtime, 86400), intdiv($runtime % 86400, 3600), intdiv($runtime % 3600, 60), $runtime % 60);
		}
		$reassemble = self::number($status, 'reassemble');
		$facts = ['Status' => $text, 'Debug' => self::DEBUG[self::number($status, 'debug')] ?? 'Unknown',
			'Hostid' => sprintf('0x%08x', self::number($status, 'hostid')),
			'Reassemble' => ($reassemble & 1) === 1 ? (($reassemble & 2) === 2 ? 'yes no-df' : 'yes') : 'no'];
		$counters = [];
		$rate = static fn(string $count): string => sprintf('%.1f/s', $runtime > 0 ? (float)$count / $runtime : 0.0);
		$group = static function (string $section, array $rows) use (&$counters, $rate): void {
			foreach ($rows as $name => $value) {
				$counters[] = ['section' => $section, 'name' => (string)$name, 'value' => PfNumber::text($value), 'rate' => $rate(PfNumber::text($value))];
			}
		};
		$traffic = is_array($status['traffic'] ?? null) ? $status['traffic'] : [];
		$ifname = is_string($status['ifname'] ?? null) ? $status['ifname'] : '';
		if ($ifname !== '' && $traffic !== []) {
			$section = 'Interface Stats for ' . $ifname;
			$cell = static fn(string $family, string $direction, string $field): string => PfNumber::text($traffic[$family][$direction][$field] ?? 0);
			foreach ([['Bytes In', 'in', 'bytes'], ['Bytes Out', 'out', 'bytes'], ['Packets In / Passed', 'in', 'pass_packets'],
				['Packets In / Blocked', 'in', 'block_packets'], ['Packets Out / Passed', 'out', 'pass_packets'],
					['Packets Out / Blocked', 'out', 'block_packets']] as [$name, $direction, $field]) {
				foreach (['IPv4' => 'inet', 'IPv6' => 'inet6'] as $column => $family) {
					$counters[] = ['section' => $section, 'name' => "$name ($column)", 'value' => $cell($family, $direction, $field), 'rate' => ''];
				}
			}
		}
		$counters[] = ['section' => 'State Table', 'name' => 'current entries', 'value' => PfNumber::text($status['states'] ?? 0), 'rate' => ''];
		$group('State Table', self::subset($status['state_table'] ?? null, self::TABLE_COUNTERS));
		$counters[] = ['section' => 'Source Tracking Table', 'name' => 'current entries', 'value' => PfNumber::text($status['source_nodes'] ?? 0), 'rate' => ''];
		$group('Source Tracking Table', self::subset($status['source_table'] ?? null, self::TABLE_COUNTERS));
		$group('Counters', is_array($status['counters'] ?? null) ? $status['counters'] : []);
		$limitCounters = [];
		foreach (self::LIMIT_COUNTERS as $key => $name) {
			if (isset($status['limit_counters'][$key])) {
				$limitCounters[$name] = $status['limit_counters'][$key];
			}
		}
		$group('Limit Counters', $limitCounters);
		$counters[] = ['section' => 'Syncookies', 'name' => 'active', 'value' => ($status['syncookies_active'] ?? false) === true ? 'active' : 'inactive', 'rate' => ''];
		$counters[] = ['section' => 'Syncookies', 'name' => 'halfopen states', 'value' => PfNumber::text($status['halfopen_states'] ?? 0), 'rate' => ''];
		return ['facts' => $facts, 'counters' => $counters];
	}

	/** @return array<string,mixed> the listed keys of a counter group, in the listed order */
	private static function subset(mixed $group, array $keys): array {
		$rows = [];
		foreach ($keys as $key) {
			if (is_array($group) && array_key_exists($key, $group)) {
				$rows[$key] = $group[$key];
			}
		}
		return $rows;
	}

	private static function number(array $row, string $key): int {
		$value = $row[$key] ?? 0;
		if (!is_int($value) || $value < 0) {
			throw new RuntimeException('Unexpected packet filter status.');
		}
		return $value;
	}

	/**
	 * @param list<array{name:string,limit:int}> $rows
	 * @return array<string,string> pool name to hard limit
	 */
	public static function limits(array $rows): array {
		$limits = [];
		foreach ($rows as $row) {
			$limits[$row['name']] = (string)$row['limit'];
		}
		return $limits;
	}

	/**
	 * @param list<array{name:string,value:int,unit:string,text:string}> $rows
	 * @return array<string,string> timeout name to value as pfctl prints it
	 */
	public static function timeouts(array $rows): array {
		$timeouts = [];
		foreach ($rows as $row) {
			$timeouts[$row['name']] = $row['text'];
		}
		return $timeouts;
	}

	/**
	 * @param list<array<string,mixed>> $rows
	 * @return array<string,array{references:string,cleared:string,stats:array<string,array<string,array{0:string,1:string}>>}>
	 */
	public static function interfaces(array $rows): array {
		$interfaces = [];
		foreach ($rows as $row) {
			$stats = [];
			foreach (['4', '6'] as $family) {
				foreach (['inpass', 'inblock', 'outpass', 'outblock'] as $kind) {
					$cell = $row['stats'][$family][$kind] ?? null;
					if (is_array($cell)) {
						$stats[$family][$kind] = [PfNumber::text($cell['packets'] ?? null), PfNumber::text($cell['bytes'] ?? null)];
					}
				}
			}
			$cleared = (int)($row['cleared'] ?? 0);
			$interfaces[(string)$row['name']] = ['references' => PfNumber::text($row['references'] ?? 0),
				'cleared' => $cleared > 0 ? sprintf('%s %s %2d %s', date('D', $cleared), date('M', $cleared), (int)date('j', $cleared), date('H:i:s Y', $cleared)) : '',
				'stats' => $stats];
		}
		return $interfaces;
	}

	/** The tile values: status, state entries against their limit, search rate and rule matches. */
	public static function summary(array $facts, array $counters, array $limits): array {
		$find = static function (string $section, string $name) use ($counters): array {
			foreach ($counters as $counter) {
				if ($counter['section'] === $section && $counter['name'] === $name) return $counter;
			}
			return ['value' => '', 'rate' => ''];
		};
		$status = $facts['Status'] ?? '';
		return [
			'enabled' => stripos($status, 'Enabled') === 0,
			'status' => preg_replace('/\s+for\s+.*\z/', '', $status) ?: 'Unknown',
			'since' => preg_match('/\sfor\s+(.+)\z/', $status, $m) ? $m[1] : null,
			'stateEntries' => $find('State Table', 'current entries')['value'],
			'stateLimit' => $limits['states'] ?? null,
			'searchRate' => $find('State Table', 'searches')['rate'],
			'matches' => $find('Counters', 'match')['value'],
			'matchRate' => $find('Counters', 'match')['rate'],
		];
	}

	/** The statistics as plain console text. */
	public static function text(array $facts, array $counters): string {
		$lines = [];
		foreach ($facts as $name => $value) {
			$lines[] = "$name: $value";
		}
		$section = null;
		foreach ($counters as $counter) {
			if ($counter['section'] !== $section) {
				$section = $counter['section'];
				$lines[] = '';
				$lines[] = $section;
			}
			$lines[] = sprintf('  %-26s %20s %14s', $counter['name'], $counter['value'], $counter['rate']);
		}
		return implode("\n", $lines);
	}
}
