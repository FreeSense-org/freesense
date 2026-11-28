<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\System\Native;

use FreeSense\System\CommandOutput;
use RuntimeException;

/* Typed access to the read-only native helper. Every fact is one closed query; nothing is parsed from tool text. */
final class SystemInfo implements SystemFacts, NetworkFacts, ProcessFacts, PfFacts {
	public const HELPER = '/usr/local/sbin/freesense-sysinfo';
	private const ABI = 1;
	private const FAMILIES = ['inet', 'inet6', 'unix'];
	private const FILE_PATH = '#\A(?:/var/|/tmp/|/var/run/)[A-Za-z0-9._/-]{1,190}\z#D';
	private const SYSCTL_NAME = '/\A(?=.{1,64}\z)[a-z][a-z0-9._-]*(?:\.%[a-z]+)?\z/D';

	private bool $checked = false;

	public function __construct(private readonly string $helper = self::HELPER) {}

	/** One sysctl value: integer, string, list of integers or {sec,usec}. */
	public function sysctl(string $name): int|string|array {
		if (preg_match(self::SYSCTL_NAME, $name) !== 1) {
			throw new \InvalidArgumentException('Invalid system value name.');
		}
		$row = $this->object(['sysctl', $name]);
		if (($row['name'] ?? null) !== $name || !isset($row['value']) || !(is_int($row['value']) || is_string($row['value']) || self::numbers($row['value']))) {
			throw new RuntimeException('Unexpected system value reply.');
		}
		return $row['value'];
	}

	public function sysctlOrNull(string $name): int|string|array|null {
		try {
			return $this->sysctl($name);
		} catch (RuntimeException) {
			return null;
		}
	}

	public function sysctlTree(string $prefix): array {
		if (preg_match('/\A[a-z][a-z0-9._%-]{0,63}\z/D', $prefix) !== 1) {
			throw new \InvalidArgumentException('Invalid system value prefix.');
		}
		$rows = $this->rows(['sysctl-tree', $prefix]);
		$result = [];
		foreach ($rows as $row) {
			if (!is_array($row) || !is_string($row['name'] ?? null) || !(is_int($row['value'] ?? null) || is_string($row['value'] ?? null) || self::numbers($row['value'] ?? null))) {
				throw new RuntimeException('Unexpected system value reply.');
			}
			$result[$row['name']] = $row['value'];
		}
		return $result;
	}

	public function kenv(string $name): string {
		if (preg_match('/\A[a-z][a-z0-9._-]{0,63}\z/D', $name) !== 1) {
			throw new \InvalidArgumentException('Invalid kernel environment name.');
		}
		$row = $this->object(['kenv', $name]);
		if (($row['name'] ?? null) !== $name || !is_string($row['value'] ?? null)) {
			throw new RuntimeException('Unexpected kernel environment reply.');
		}
		return $row['value'];
	}

	public function kenvOrNull(string $name): ?string {
		try {
			return $this->kenv($name);
		} catch (RuntimeException) {
			return null;
		}
	}

	/** @return array{boot:int,seconds:int} */
	public function uptime(): array {
		$row = $this->object(['uptime']);
		return ['boot' => self::int($row, 'boot'), 'seconds' => self::int($row, 'seconds')];
	}

	/** @return array{one:float,five:float,fifteen:float} */
	public function loadAverage(): array {
		$row = $this->object(['loadavg']);
		return ['one' => self::float($row, 'one'), 'five' => self::float($row, 'five'), 'fifteen' => self::float($row, 'fifteen')];
	}

	/** @return array{physical:int,pagesize:int,pages:array<string,int>,swap:array{devices:int,pages:int,used:int}} */
	public function memory(): array {
		$row = $this->object(['memory']);
		$pages = is_array($row['pages'] ?? null) ? $row['pages'] : throw new RuntimeException('Unexpected memory reply.');
		$swap = is_array($row['swap'] ?? null) ? $row['swap'] : throw new RuntimeException('Unexpected memory reply.');
		return [
			'physical' => self::int($row, 'physical'), 'pagesize' => self::int($row, 'pagesize'),
			'pages' => array_map(static fn(mixed $v): int => is_int($v) ? $v : throw new RuntimeException('Unexpected memory reply.'), $pages),
			'swap' => ['devices' => self::int($swap, 'devices'), 'pages' => self::int($swap, 'pages'), 'used' => self::int($swap, 'used')],
		];
	}

	/** @return list<array<string,mixed>> */
	public function mounts(): array {
		return $this->rows(['mounts']);
	}

	/** @return list<array<string,mixed>> */
	public function interfaces(): array {
		return $this->rows(['interfaces']);
	}


	public function routes(string $family, ?int $fib = null): array {
		self::family($family, false);
		if ($fib !== null && ($fib < 0 || $fib > 255)) {
			throw new \InvalidArgumentException('Invalid routing table number.');
		}
		return $this->rows(['routes', $family, ...($fib === null ? [] : [(string)$fib])]);
	}

	public function neighbours(string $family): array {
		self::family($family, false);
		return $this->rows(['neighbours', $family]);
	}

	public function sockets(string $family): array {
		self::family($family, true);
		return $this->rows(['sockets', $family]);
	}

	public function bpf(): array {
		return $this->rows(['bpf']);
	}

	public function wlanStations(string $device): array {
		if (preg_match('/\A[a-z][a-z0-9_.]{0,14}\z/D', $device) !== 1) {
			throw new \InvalidArgumentException('Invalid interface name.');
		}
		return $this->rows(['wlan-stations', $device]);
	}

	public function processes(): array {
		return $this->rows(['processes']);
	}

	public function holders(string $path): array {
		self::path($path);
		return $this->rows(['holders', $path]);
	}

	public function pidfile(string $path): ?array {
		if (!str_starts_with($path, '/var/run/')) {
			throw new \InvalidArgumentException('Invalid pidfile path.');
		}
		self::path($path);
		$row = $this->object(['pidfile', $path]);
		if (($row['exists'] ?? null) === false) {
			return null;
		}
		if (($row['exists'] ?? null) !== true || !is_bool($row['locked'] ?? null)) {
			throw new RuntimeException('Unexpected pidfile reply.');
		}
		return ['pid' => self::int($row, 'pid'), 'locked' => $row['locked'], 'uid' => self::int($row, 'uid')];
	}

	public function pfStatus(): array {
		$row = $this->object(['pf-status']);
		if (!is_bool($row['running'] ?? null) || !is_array($row['counters'] ?? null) || !is_array($row['traffic'] ?? null)) {
			throw new RuntimeException('Unexpected packet filter reply.');
		}
		return $row;
	}

	public function pfTables(): array {
		return $this->rows(['pf-tables']);
	}

	public function pfTable(string $name): array {
		if (preg_match('/\A[A-Za-z0-9_.-]{1,31}\z/D', $name) !== 1) {
			throw new \InvalidArgumentException('Invalid table name.');
		}
		return $this->rows(['pf-table', $name]);
	}

	public function pfStates(?int $limit = null): array {
		if ($limit !== null && ($limit < 1 || $limit > 50000)) {
			throw new \InvalidArgumentException('Invalid state limit.');
		}
		$row = $this->object(['pf-states', ...($limit === null ? [] : [(string)$limit])]);
		if (!is_array($row['states'] ?? null) || !array_is_list($row['states']) || !is_int($row['total'] ?? null) || !is_bool($row['truncated'] ?? null)) {
			throw new RuntimeException('Unexpected packet filter reply.');
		}
		return ['states' => $row['states'], 'total' => $row['total'], 'truncated' => $row['truncated']];
	}

	public function pfLimits(): array {
		return $this->typedRows(['pf-limits'], ['name' => 'string', 'limit' => 'int']);
	}

	public function pfTimeouts(): array {
		return $this->typedRows(['pf-timeouts'], ['name' => 'string', 'value' => 'int', 'unit' => 'string', 'text' => 'string']);
	}

	public function pfInterfaces(?string $name = null): array {
		if ($name !== null && preg_match('/\A[a-z][a-z0-9_.]{0,14}\z/D', $name) !== 1) {
			throw new \InvalidArgumentException('Invalid interface name.');
		}
		return $this->typedRows(['pf-interfaces', ...($name === null ? [] : [$name])],
			['name' => 'string', 'flags' => 'list', 'cleared' => 'int', 'references' => 'int', 'stats' => 'array']);
	}

	public function pfRules(): array {
		return $this->typedRows(['pf-rules'], ['ruleset' => 'string', 'number' => 'int', 'action' => 'string', 'label' => 'string', 'labels' => 'list',
			'anchor' => 'string', 'evaluations' => 'int', 'packets' => 'int', 'bytes' => 'int', 'states' => 'int', 'state_creations' => 'int',
			'source' => 'array', 'destination' => 'array', 'rule' => 'string']);
	}

	public function pfLabels(): array {
		return $this->typedRows(['pf-labels'], ['label' => 'string', 'evaluations' => 'int', 'packets' => 'int', 'bytes' => 'int', 'packets_in' => 'int',
			'bytes_in' => 'int', 'packets_out' => 'int', 'bytes_out' => 'int', 'states' => 'int', 'creations' => 'int']);
	}

	public function pfSources(): array {
		return $this->typedRows(['pf-sources'], ['source' => 'string', 'destination' => 'string', 'family' => 'string', 'states' => 'int',
			'connections' => 'int', 'rule' => 'int', 'rate' => 'array']);
	}

	public function pfQueues(): array {
		return $this->typedRows(['pf-queues'], ['name' => 'string', 'interface' => 'string', 'bandwidth' => 'int']);
	}

	public function pfAnchors(): array {
		$names = $this->rows(['pf-anchors']);
		foreach ($names as $name) {
			if (!is_string($name) || $name === '') {
				throw new RuntimeException('Unexpected packet filter reply.');
			}
		}
		return $names;
	}

	public function pfEthernet(): array {
		return $this->typedRows(['pf-ethernet'], ['number' => 'int', 'action' => 'string', 'direction' => 'string', 'interface' => 'string',
			'protocol' => 'int', 'label' => 'string', 'labels' => 'list', 'anchor' => 'string', 'evaluations' => 'int', 'packets' => 'int', 'bytes' => 'int']);
	}

	/**
	 * Rows of one helper list whose listed keys have the given types ('int', 'string', 'list', 'array').
	 * @param list<string> $arguments
	 * @param array<string,string> $types
	 * @return list<array<string,mixed>>
	 */
	private function typedRows(array $arguments, array $types): array {
		$rows = $this->rows($arguments);
		foreach ($rows as $row) {
			if (!is_array($row)) {
				throw new RuntimeException('Unexpected packet filter reply.');
			}
			foreach ($types as $key => $type) {
				$value = $row[$key] ?? null;
				if (!match ($type) {
					'int' => is_int($value), 'string' => is_string($value), 'list' => is_array($value) && array_is_list($value),
					default => is_array($value),
				}) {
					throw new RuntimeException('Unexpected packet filter reply.');
				}
			}
		}
		return $rows;
	}

	private static function family(string $family, bool $unix): void {
		if (!in_array($family, self::FAMILIES, true) || ($family === 'unix' && !$unix)) {
			throw new \InvalidArgumentException('Invalid address family.');
		}
	}

	private static function path(string $path): void {
		if (preg_match(self::FILE_PATH, $path) !== 1 || str_contains($path, '..') || str_contains($path, '//') || str_ends_with($path, '/')) {
			throw new \InvalidArgumentException('Invalid file path.');
		}
	}

	/**
	 * @param list<string> $arguments
	 * @return array<string,mixed>
	 */
	private function object(array $arguments): array {
		$data = $this->decode($arguments);
		if (array_is_list($data)) {
			throw new RuntimeException('Unexpected system reply.');
		}
		return $data;
	}

	/**
	 * @param list<string> $arguments
	 * @return list<array<string,mixed>>
	 */
	private function rows(array $arguments): array {
		$data = $this->decode($arguments);
		if (!array_is_list($data)) {
			throw new RuntimeException('Unexpected system reply.');
		}
		return $data;
	}

	/**
	 * @param list<string> $arguments
	 * @return array<mixed>
	 */
	private function decode(array $arguments): array {
		$this->handshake();
		$result = CommandOutput::read([$this->helper, ...$arguments], 4 * 1024 * 1024, []);
		if ($result->exitCode !== 0) {
			throw new RuntimeException('The system query was refused or failed.');
		}
		try {
			$data = json_decode($result->stdout, true, 16, JSON_THROW_ON_ERROR);
		} catch (\JsonException) {
			throw new RuntimeException('The system query returned invalid data.');
		}
		return is_array($data) ? $data : throw new RuntimeException('Unexpected system reply.');
	}

	private function handshake(): void {
		if ($this->checked) {
			return;
		}
		$result = CommandOutput::read([$this->helper, '--version'], 16, []);
		if ($result->exitCode !== 0 || trim($result->stdout) !== (string)self::ABI) {
			throw new RuntimeException('The native system helper does not match this release.');
		}
		$this->checked = true;
	}

	private static function numbers(mixed $value): bool {
		if (!is_array($value)) {
			return false;
		}
		if (array_is_list($value)) {
			return array_filter($value, static fn(mixed $v): bool => !is_int($v)) === [];
		}
		return array_keys($value) === ['sec', 'usec'] && is_int($value['sec']) && is_int($value['usec']);
	}

	/** @param array<mixed> $row */
	private static function int(array $row, string $key): int {
		return isset($row[$key]) && is_int($row[$key]) ? $row[$key] : throw new RuntimeException('Unexpected system reply.');
	}

	/** @param array<mixed> $row */
	private static function float(array $row, string $key): float {
		return isset($row[$key]) && (is_float($row[$key]) || is_int($row[$key])) ? (float)$row[$key] : throw new RuntimeException('Unexpected system reply.');
	}
}
