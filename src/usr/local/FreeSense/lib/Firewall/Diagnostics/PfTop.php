<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Firewall\PfEndpoint;
use FreeSense\Firewall\PfNumber;
use Closure;
use FreeSense\System\Native\PfFacts;
use FreeSense\System\Native\SystemInfo;

/**
 * pfTop views computed from the bounded state list and the typed rule, label and queue facts; pftop(8) is not required.
 * State views rank the states captured in one read (see StateTable for the record limit).
 * Rules, label and queue views list the native rule, label and queue statistics.
 */
final readonly class PfTop {
	public const int MAX_RESPONSE = 524288;
	private const int MAX_ROWS = 5000;
	private const int MAX_TEXT = 262144;

	private const array COLUMNS = [
		'default' => ['proto' => 'Protocol', 'dir' => 'Dir', 'source' => 'Source', 'destination' => 'Destination', 'state' => 'State',
			'age' => 'Age', 'expires' => 'Expires', 'packets' => 'Packets', 'bytes' => 'Bytes'],
		'long' => ['proto' => 'Protocol', 'dir' => 'Dir', 'interface' => 'Interface', 'source' => 'Source', 'destination' => 'Destination',
			'translated' => 'Original (NAT)', 'state' => 'State', 'age' => 'Age', 'expires' => 'Expires', 'packets' => 'Packets', 'bytes' => 'Bytes', 'rule' => 'Rule'],
		'size' => ['proto' => 'Protocol', 'dir' => 'Dir', 'source' => 'Source', 'destination' => 'Destination', 'packets' => 'Packets',
			'bytes' => 'Bytes', 'average' => 'Bytes per packet'],
		'speed' => ['proto' => 'Protocol', 'dir' => 'Dir', 'source' => 'Source', 'destination' => 'Destination', 'age' => 'Age',
			'bytes' => 'Bytes', 'rate' => 'Bytes per second'],
		'state' => ['proto' => 'Protocol', 'dir' => 'Dir', 'source' => 'Source', 'destination' => 'Destination', 'state' => 'State', 'expires' => 'Expires'],
		'time' => ['proto' => 'Protocol', 'dir' => 'Dir', 'source' => 'Source', 'destination' => 'Destination', 'age' => 'Age', 'expires' => 'Expires'],
		'rules' => ['number' => 'Rule', 'rule' => 'Definition', 'evaluations' => 'Evaluations', 'packets' => 'Packets', 'bytes' => 'Bytes', 'states' => 'States'],
		'label' => ['label' => 'Label', 'evaluations' => 'Evaluations', 'packets' => 'Packets', 'bytes' => 'Bytes', 'packets_in' => 'Packets in',
			'bytes_in' => 'Bytes in', 'packets_out' => 'Packets out', 'bytes_out' => 'Bytes out', 'states' => 'States', 'creations' => 'State creations'],
	];

	public function __construct(private StateTable $states = new StateTable(), private PfFacts $facts = new SystemInfo()) {}

	/** Unsigned decimal strings, as the native counters can exceed PHP_INT_MAX. */
	public static function sum(string $a, string $b): string {
		$result = '';
		$carry = 0;
		for ($i = strlen($a) - 1, $j = strlen($b) - 1; $i >= 0 || $j >= 0 || $carry; --$i, --$j) {
			$digit = ($i >= 0 ? (int)$a[$i] : 0) + ($j >= 0 ? (int)$b[$j] : 0) + $carry;
			$result = ($digit % 10) . $result;
			$carry = intdiv($digit, 10);
		}
		return $result === '' ? '0' : $result;
	}

	public static function compare(string $a, string $b): int {
		return strlen($a) <=> strlen($b) ?: strcmp($a, $b);
	}

	private static function project(array $row, string $view): array {
		$packets = self::sum($row['packets_in'], $row['packets_out']);
		$bytes = self::sum($row['bytes_in'], $row['bytes_out']);
		$full = ['proto' => $row['protocol'], 'dir' => $row['direction'], 'interface' => $row['interface'], 'source' => $row['source'],
			'destination' => $row['destination'], 'state' => $row['state'], 'age' => $row['age'], 'expires' => $row['expires'],
			'packets' => $packets, 'bytes' => $bytes, 'rule' => $row['rule'],
			'translated' => $row['original_source'] === null && $row['original_destination'] === null ? null
				: ($row['original_source'] ?? $row['source']) . ' → ' . ($row['original_destination'] ?? $row['destination']),
			'average' => (float)$packets > 0 ? (int)round((float)$bytes / (float)$packets) : 0,
			'rate' => $row['age'] > 0 ? (int)round((float)$bytes / $row['age']) : null];
		return array_intersect_key($full, self::COLUMNS[$view]);
	}

	private static function order(string $sort): ?Closure {
		$port = static fn(string $endpoint): int => (int)(PfEndpoint::split($endpoint)[1] ?? -1);
		$address = static fn(string $endpoint): string => PfEndpoint::key(PfEndpoint::split($endpoint)[0]);
		return match ($sort) {
			'age' => static fn(array $a, array $b): int => $b['age'] <=> $a['age'],
			'exp' => static fn(array $a, array $b): int => $b['expires'] <=> $a['expires'],
			'bytes' => static fn(array $a, array $b): int => self::compare(self::sum($b['bytes_in'], $b['bytes_out']), self::sum($a['bytes_in'], $a['bytes_out'])),
			'pkt' => static fn(array $a, array $b): int => self::compare(self::sum($b['packets_in'], $b['packets_out']), self::sum($a['packets_in'], $a['packets_out'])),
			'src' => static fn(array $a, array $b): int => $address($a['source']) <=> $address($b['source']),
			'dest' => static fn(array $a, array $b): int => $address($a['destination']) <=> $address($b['destination']),
			'sport' => static fn(array $a, array $b): int => $port($a['source']) <=> $port($b['source']),
			'dport' => static fn(array $a, array $b): int => $port($a['destination']) <=> $port($b['destination']),
			default => null,
		};
	}

	/** @return array{0:list<array>,1:bool} the rows within the response budget and whether the budget cut the list */
	private static function bounded(array $rows): array {
		$kept = [];
		$size = 512;
		foreach ($rows as $row) {
			$size += strlen(json_encode($row, JSON_THROW_ON_ERROR)) + 1;
			if ($size > self::MAX_RESPONSE) return [$kept, true];
			$kept[] = $row;
		}
		return [$kept, false];
	}

	private function columns(string $view): array {
		return array_map(null, array_keys(self::COLUMNS[$view]), array_values(self::COLUMNS[$view]));
	}

	public function read(PfTopFilter $filter): array {
		return match ($filter->view) {
			'rules' => $this->rules(),
			'label' => $this->labels(),
			'queue' => $this->queues(),
			default => $this->stateView($filter),
		};
	}

	private function stateView(PfTopFilter $filter): array {
		$captured = [];
		$scan = $this->states->read(StateFilter::fromInput([]), static function (array $row) use (&$captured, $filter): void {
			if ($filter->predicate === null || ($filter->predicate)($row)) $captured[] = $row;
		});
		if (($order = self::order($filter->sort)) !== null) usort($captured, $order);
		$limited = array_slice($captured, 0, min($filter->limit, self::MAX_ROWS));
		[$rows, $cut] = self::bounded(array_map(static fn(array $row): array => self::project($row, $filter->view), $limited));
		$reasons = $scan['reasons'];
		if (count($captured) > count($limited)) $reasons[] = 'rows';
		if ($cut) $reasons[] = 'response';
		return ['view' => $filter->view, 'columns' => $this->columns($filter->view), 'rows' => $rows, 'matched' => count($captured),
			'scanned' => $scan['scanned'], 'total' => $scan['total'], 'shown' => count($rows), 'truncated' => $reasons !== [],
			'reasons' => array_values(array_unique($reasons))];
	}

	private function listView(string $view, array $rows, bool $capped): array {
		[$kept, $cut] = self::bounded($rows);
		return ['view' => $view, 'columns' => $this->columns($view), 'rows' => $kept, 'matched' => count($rows), 'scanned' => count($rows),
			'total' => count($rows), 'shown' => count($kept), 'truncated' => $capped || $cut, 'reasons' => $capped ? ['rows'] : ($cut ? ['response'] : [])];
	}

	private function rules(): array {
		$rules = [];
		foreach ($this->facts->pfRules() as $fact) {
			if (count($rules) >= self::MAX_ROWS) {
				return $this->listView('rules', $rules, true);
			}
			$rules[] = ['number' => $fact['number'], 'rule' => substr($fact['rule'], 0, 1024), 'evaluations' => PfNumber::text($fact['evaluations']),
				'packets' => PfNumber::text($fact['packets']), 'bytes' => PfNumber::text($fact['bytes']), 'states' => PfNumber::text($fact['states'])];
		}
		return $this->listView('rules', $rules, false);
	}

	private function labels(): array {
		$rows = [];
		foreach ($this->facts->pfLabels() as $fact) {
			if (count($rows) >= self::MAX_ROWS) {
				return $this->listView('label', $rows, true);
			}
			$row = ['label' => $fact['label']];
			foreach (['evaluations', 'packets', 'bytes', 'packets_in', 'bytes_in', 'packets_out', 'bytes_out', 'states', 'creations'] as $name) {
				$row[$name] = PfNumber::text($fact[$name]);
			}
			$rows[] = $row;
		}
		return $this->listView('label', $rows, false);
	}

	/** One line per queue, as the queue statistics read: the interface line has no name. */
	private function queues(): array {
		$lines = [];
		foreach ($this->facts->pfQueues() as $queue) {
			$root = $queue['name'] === '';
			$lines[] = ($root ? 'altq on ' . $queue['interface'] : 'queue ' . $queue['name'] . ' on ' . $queue['interface'])
				. ' bandwidth ' . self::bandwidth((int)($root ? ($queue['interface_bandwidth'] ?? $queue['bandwidth']) : $queue['bandwidth']))
				. ' priority ' . (int)($queue['priority'] ?? 0) . ' qlimit ' . (int)($queue['qlimit'] ?? 0)
				. (($queue['scheduler'] ?? '') === '' ? '' : ' scheduler ' . $queue['scheduler']) . (($queue['parent'] ?? '') === '' ? '' : ' parent ' . $queue['parent']);
		}
		$text = trim(preg_replace('/[^\x09\x0a\x20-\x7e]/', '?', implode("\n", $lines)));
		return ['view' => 'queue', 'text' => substr($text, 0, self::MAX_TEXT), 'truncated' => strlen($text) > self::MAX_TEXT,
			'reasons' => strlen($text) > self::MAX_TEXT ? ['bytes'] : []];
	}

	private static function bandwidth(int $bits): string {
		foreach ([1000000000 => 'Gb', 1000000 => 'Mb', 1000 => 'Kb'] as $size => $unit) {
			if ($bits >= $size && $bits % $size === 0) return intdiv($bits, $size) . $unit;
		}
		return $bits . 'b';
	}
}
