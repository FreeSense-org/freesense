<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

/**
 * Test-only: turns recorded `pfctl` text into the fact rows the native helper returns, so a fixture written as pfctl output
 * can feed FakePfFacts. Production code never parses this text.
 */
final class PfTextFixture {
	private const array TCP = ['CLOSED', 'LISTEN', 'SYN_SENT', 'SYN_RCVD', 'ESTABLISHED', 'CLOSE_WAIT', 'FIN_WAIT_1', 'CLOSING', 'LAST_ACK', 'FIN_WAIT_2', 'TIME_WAIT'];
	private const array LOOSE = ['NO_TRAFFIC', 'SINGLE', 'MULTIPLE'];
	private const array PROTOCOLS = ['icmp' => 1, 'tcp' => 6, 'udp' => 17, 'ipv6-icmp' => 58, 'sctp' => 132, 'esp' => 50, 'gre' => 47];

	/** `pfctl -vvsi` text to the pf-status fact; $now is the Unix time the uptime is counted back from. */
	public static function status(string $text, int $now): array {
		$status = ['running' => false, 'since' => 0, 'debug' => 0, 'hostid' => 0, 'ifname' => '', 'states' => 0, 'source_nodes' => 0, 'halfopen_states' => 0,
			'syncookies_active' => false, 'reassemble' => 0, 'counters' => [], 'limit_counters' => [], 'state_table' => [], 'source_table' => [], 'traffic' => []];
		$section = '';
		$traffic = [];
		foreach (explode("\n", $text) as $line) {
			if (trim($line) === '') continue;
			$indent = strlen($line) - strlen(ltrim($line));
			$parts = preg_split('/\s{2,}/', trim($line));
			if (str_starts_with($line, 'Status:')) {
				preg_match('/\AStatus: (Enabled|Disabled)(?: for (\d+) days (\d+):(\d+):(\d+))?\s+Debug: (\w+)/', $line, $m);
				$status['running'] = $m[1] === 'Enabled';
				if (isset($m[2]) && $m[2] !== '') $status['since'] = $now - ((int)$m[2] * 86400 + (int)$m[3] * 3600 + (int)$m[4] * 60 + (int)$m[5]);
				$status['debug'] = (int)array_search($m[6], ['None', 'Urgent', 'Misc', 'Loud'], true);
				continue;
			}
			if ($indent === 0 && str_starts_with($line, 'Hostid:')) {
				$status['hostid'] = (int)hexdec(substr($parts[1], 2));
				continue;
			}
			if ($indent === 0 && str_starts_with($line, 'Checksum:')) continue;
			if ($indent === 0 && str_starts_with($line, 'Reassemble')) {
				$status['reassemble'] = ($parts[1] ?? 'no') === 'no' ? 0 : 1;
				continue;
			}
			if ($indent === 0) {
				$section = $parts[0];
				if (str_starts_with($section, 'Interface Stats for ')) {
					$status['ifname'] = substr($section, 20);
					$section = 'Interface';
					$label = '';
				}
				continue;
			}
			$name = array_shift($parts);
			if ($section === 'Interface') {
				if ($parts === []) {
					$label = $name;
					continue;
				}
				$column = ['inet', 'inet6'];
				foreach ($column as $i => $family) {
					$value = (int)($parts[$i] ?? 0);
					if ($name === 'Bytes In') $traffic[$family]['in']['bytes'] = $value;
					elseif ($name === 'Bytes Out') $traffic[$family]['out']['bytes'] = $value;
					else $traffic[$family][$label === 'Packets In' ? 'in' : 'out'][$name === 'Passed' ? 'pass_packets' : 'block_packets'] = $value;
				}
				continue;
			}
			$value = $parts[0] ?? '';
			$number = preg_match('/\A\d+\z/', $value) === 1 ? (int)$value : null;
			match ($section) {
				'State Table', 'Source Tracking Table' => self::table($status, $section === 'State Table', $name, $number),
				'Counters' => $status['counters'][$name] = $number,
				'Limit Counters' => $status['limit_counters'][str_replace(' ', '-', $name)] = $number,
				'Syncookies' => match ($name) {
					'active' => $status['syncookies_active'] = $value === 'active',
					'halfopen states' => $status['halfopen_states'] = $number,
					default => null,
				},
				default => null,
			};
		}
		foreach (['inet', 'inet6'] as $family) {
			foreach (['in', 'out'] as $direction) {
				$traffic[$family][$direction] = ($traffic[$family][$direction] ?? []) + ['pass_packets' => 0, 'block_packets' => 0, 'bytes' => 0];
			}
		}
		$status['traffic'] = $traffic;
		return $status;
	}

	private static function table(array &$status, bool $state, string $name, ?int $number): void {
		if ($name === 'current entries') {
			$status[$state ? 'states' : 'source_nodes'] = $number;
		} else {
			$status[$state ? 'state_table' : 'source_table'][$name] = $number;
		}
	}

	/** `pfctl -vvsm` text. @return list<array{name:string,limit:int}> */
	public static function limits(string $text): array {
		$rows = [];
		foreach (explode("\n", $text) as $line) {
			if (preg_match('/\A(\S+)\s+hard limit\s+(\d+)\z/', trim($line), $m)) $rows[] = ['name' => $m[1], 'limit' => (int)$m[2]];
		}
		return $rows;
	}

	/** `pfctl -vvst` text. @return list<array{name:string,value:int,unit:string,text:string}> */
	public static function timeouts(string $text): array {
		$rows = [];
		foreach (explode("\n", $text) as $line) {
			if (preg_match('/\A(\S+)\s+((\d+)(s| states))\z/', trim($line), $m)) {
				$rows[] = ['name' => $m[1], 'value' => (int)$m[3], 'unit' => $m[4] === 's' ? 'seconds' : 'states', 'text' => $m[2]];
			}
		}
		return $rows;
	}

	/** `pfctl -vvsI` text. @return list<array<string,mixed>> */
	public static function interfaces(string $text): array {
		$rows = [];
		foreach (explode("\n", $text) as $line) {
			if ($line === '') continue;
			if ($line[0] !== "\t" && $line[0] !== ' ') {
				$rows[] = ['name' => trim($line), 'flags' => [], 'cleared' => 0, 'references' => 0, 'stats' => []];
				continue;
			}
			$line = trim($line);
			$last = array_key_last($rows);
			if (preg_match('/\AReferences:\s+(\d+)/', $line, $m)) {
				$rows[$last]['references'] = (int)$m[1];
			} elseif (preg_match('/\ACleared:\s+(.+)\z/', $line, $m)) {
				$rows[$last]['cleared'] = (int)strtotime($m[1] . ' UTC');
			} elseif (preg_match('/\A(In|Out)(4|6)\/(Pass|Block):\s+\[\s*Packets:\s+(\d+)\s+Bytes:\s+(\d+)/', $line, $m)) {
				$rows[$last]['stats'][$m[2]][strtolower($m[1] . $m[3])] = ['packets' => (int)$m[4], 'bytes' => (int)$m[5]];
			}
		}
		return $rows;
	}

	/** `pfctl -s Sources` text; a line that does not parse becomes a malformed row. @return list<array<string,mixed>> */
	public static function sources(string $text): array {
		$rows = [];
		foreach (explode("\n", $text) as $line) {
			if ($line === '') continue;
			if (preg_match('/\A(\S+) -> (\S+) \( states (\d+), connections (\d+), rate (\d+)\.(\d)\/(\d+)s \)\z/', $line, $m)) {
				$rows[] = ['source' => $m[1], 'destination' => $m[2], 'family' => str_contains($m[1], ':') ? 'inet6' : 'inet', 'states' => (int)$m[3],
					'connections' => (int)$m[4], 'rate' => ['count' => (int)$m[5] * 1000 + (int)$m[6] * 100, 'limit' => 0, 'seconds' => (int)$m[7], 'last' => 0]];
			} else {
				$rows[] = ['source' => $line];
			}
		}
		return $rows;
	}

	/** `pfctl -vsr` text. @return list<array<string,mixed>> */
	public static function rules(string $text): array {
		$rows = [];
		foreach (explode("\n", $text) as $line) {
			if (preg_match('/\A@(\d+) (.+)\z/s', $line, $m)) {
				$rows[] = ['ruleset' => 'filter', 'number' => (int)$m[1], 'rule' => $m[2], 'evaluations' => 0, 'packets' => 0, 'bytes' => 0, 'states' => 0];
			} elseif ($rows !== [] && preg_match('/\A\s+\[ Evaluations: (\d+)\s+Packets: (\d+)\s+Bytes: (\d+)\s+States: (\d+)\s+\]\z/', $line, $m)) {
				[, $rows[array_key_last($rows)]['evaluations'], $rows[array_key_last($rows)]['packets'], $rows[array_key_last($rows)]['bytes'], $rows[array_key_last($rows)]['states']] = $m;
			}
		}
		return $rows;
	}

	/** `pfctl -s labels` text. @return list<array<string,mixed>> */
	public static function labels(string $text): array {
		$names = ['evaluations', 'packets', 'bytes', 'packets_in', 'bytes_in', 'packets_out', 'bytes_out', 'states', 'creations'];
		$rows = [];
		foreach (explode("\n", $text) as $line) {
			if (preg_match('/\A(\S.*?)((?: \d{1,20}){9})\s*\z/', $line, $m)) {
				$rows[] = ['label' => $m[1]] + array_combine($names, explode(' ', ltrim($m[2])));
			}
		}
		return $rows;
	}

	/** `pfctl -vvs states` records. @return list<array<string,mixed>> */
	public static function states(string $text): array {
		$rows = [];
		$lines = array_filter(explode("\n", $text), static fn(string $line): bool => $line !== '');
		$record = [];
		foreach ($lines as $line) {
			$record[] = $line;
			if (str_starts_with($line, '   rule: ')) {
				$rows[] = self::state($record);
				$record = [];
			}
		}
		return $rows;
	}

	private static function state(array $lines): array {
		$header = array_shift($lines);
		preg_match('/\A(\S+) (\S+) ([^ ()]+)(?: \(([^ ()]+)\))? (<-|->) ([^ ()]+)(?: \(([^ ()]+)\))? +(\S+)\z/', $header, $m);
		[, $interface, $protocol, $left, $leftOriginal, $arrow, $right, $rightOriginal, $state] = $m + array_fill(0, 9, '');
		$outbound = $arrow === '->';
		$primary = ['address1' => '', 'port1' => 0, 'address0' => '', 'port0' => 0];
		$other = $primary;
		[$primary['address1'], $primary['port1']] = self::endpoint($left);
		[$primary['address0'], $primary['port0']] = self::endpoint($right);
		[$other['address1'], $other['port1']] = self::endpoint($leftOriginal === '' ? $left : $leftOriginal);
		[$other['address0'], $other['port0']] = self::endpoint($rightOriginal === '' ? $right : $rightOriginal);
		$number = self::PROTOCOLS[$protocol] ?? (int)$protocol;
		$parts = explode(':', $state);
		$names = $number === 6 ? self::TCP : self::LOOSE;
		$level = static fn(string $name): int => in_array($name, $names, true) ? (int)array_search($name, $names, true) : (int)$name;
		[$first, $second] = $number === 1 || $number === 58 ? [(int)$parts[0], (int)($parts[1] ?? 0)] : [$level($parts[0]), $level($parts[1] ?? '0')];
		$row = ['id' => 1, 'creator' => 1, 'interface' => $interface, 'family' => str_contains($primary['address1'], ':') ? 'inet6' : 'inet', 'protocol' => $number,
			'direction' => $outbound ? 'out' : 'in', 'wire' => $outbound ? $primary : $other, 'stack' => $outbound ? $other : $primary,
			'source_state' => $outbound ? $first : $second, 'destination_state' => $outbound ? $second : $first, 'rule' => 4294967295, 'age' => 0, 'expires' => 0,
			'packets' => ['0', '0'], 'bytes' => ['0', '0']];
		foreach ($lines as $line) {
			if (preg_match('/\A\s+age (\d+):(\d+):(\d+), expires in (\d+):(\d+):(\d+), (\d+):(\d+) pkts, (\d+):(\d+) bytes(.*)\z/', $line, $c)) {
				$row['age'] = (int)$c[1] * 3600 + (int)$c[2] * 60 + (int)$c[3];
				$row['expires'] = (int)$c[4] * 3600 + (int)$c[5] * 60 + (int)$c[6];
				$row['packets'] = [$c[7], $c[8]];
				$row['bytes'] = [$c[9], $c[10]];
				if (preg_match('/, rule (\d+)/', $c[11], $r)) $row['rule'] = (int)$r[1];
			}
		}
		return $row;
	}

	/** @return array{0:string,1:int} */
	private static function endpoint(string $text): array {
		if (preg_match('/\A([0-9.]+):(\d+)\z/', $text, $m) || preg_match('/\A(.+)\[(\d+)\]\z/', $text, $m)) {
			return [$m[1], (int)$m[2]];
		}
		return [$text, 0];
	}
}
