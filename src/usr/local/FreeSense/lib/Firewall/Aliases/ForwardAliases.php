<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use FreeSense\Firewall\Nat\NatSelector;
use FreeSense\Firewall\Nat\PortForward;
use DOMDocument;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Resolve address and port selectors against one catalog snapshot, including disabled reservations. */
final readonly class ForwardAliases {
	public ?AliasTables $tables;
	private array $hostnames;
	/** @var array<string,array<string,list<array{string,string}>>> alias => family => packed address ranges */
	private array $addressRanges;
	private const int MAX_REDIRECTS = 16384;
	private const array ALL_PORTS = [[0, PortRange::MAX]];

	private function __construct(public array $input, array $records, bool $draft = false) {
		$addresses = $input['addresses'] ?? [];
		$ports = $input['ports'] ?? [];
		if (!is_array($addresses) || !is_array($ports) || $input !== array_filter(['addresses' => $addresses, 'ports' => $ports])) {
			throw new InvalidArgumentException('Invalid closed NAT alias sets.');
		}
		$expressions = $draft ? HostnameAliases::sources($addresses) : [];
		$this->tables = $expressions ? null : new AliasTables($addresses, $records, $ports);
		$names = [];
		$ranges = [];
		foreach ($addresses as $name => $members) {
			$ranges[$name] = [NatSelector::INET => [], NatSelector::INET6 => []];
			foreach ($members as $member) {
				$ip = IpLiteral::parse($member);
				if ($ip !== null) {
					$ranges[$name][$ip->version() === 6 ? NatSelector::INET6 : NatSelector::INET][] = self::addressRange($member, NatSelector::INET);
				} elseif (isset($expressions[$name]) && AddressAliases::hostname($member) !== null) {
					$names[$name][$member] = true;
				}
			}
			foreach ($ranges[$name] as &$family) {
				usort($family, static fn(array $a, array $b): int => strcmp($a[0], $b[0]));
			}
			unset($family);
		}
		foreach ($records as $record) {
			foreach (['source', 'destination'] as $side) {
				$name = str_starts_with($record[$side], '@') ? substr($record[$side], 1) : null;
				$family = $record['family'];
				if ($name !== null && !($ranges[$name][$family] ?? []) && !isset($names[$name])) {
					throw new InvalidField($record['field'], "The alias $name has no " . ($family === NatSelector::INET6 ? 'IPv6' : 'IPv4') . ' member for this forward.');
				}
			}
		}
		$this->addressRanges = $ranges;
		$this->hostnames = $names;
	}

	/** One record per alias reference, in the shape the alias tables and port bindings read. */
	private static function records(array $rows): array {
		$result = [];
		foreach ($rows as $row) {
			$family = $row['family'] ?? NatSelector::INET;
			$base = ['source' => 'any', 'destination' => 'any', 'protocol' => $row['protocol'], 'family' => $family];
			$source = $row['source'] ?? 'any';
			$destination = str_starts_with($row['destination'] ?? '', '@') ? $row['destination'] : 'any';
			if (isset($row['public_port_alias']) || isset($row['source_port_alias']) || str_starts_with($source, '@') || $destination !== 'any') {
				$record = ['source' => $source, 'destination' => $destination, 'field' => str_starts_with($source, '@') ? 'source' : 'destination'] + $base;
				foreach (['source_port_alias' => 'source_port_alias', 'public_port_alias' => 'destination_port_alias'] as $key => $field) {
					if (isset($row[$key])) {
						$record[$field] = $row[$key];
					}
				}
				$result[] = $record;
			}
			if (str_starts_with($row['target'] ?? '', '@')) {
				$result[] = ['source' => $row['target'], 'field' => 'target'] + $base;
			}
			if (isset($row['target_port_alias'])) {
				$result[] = ['destination_port_alias' => $row['target_port_alias'], 'field' => 'target_port_alias'] + $base;
			}
		}
		return $result;
	}

	public static function fromDocument(DOMDocument $doc, array $rows, ?AliasCatalog $edited = null, ?AliasGraph $graph = null): self {
		$records = self::records($rows);
		$addresses = $ports = [];
		if (AliasGraph::references($records)) {
			try {
				$addresses = $edited === AliasCatalog::Addresses ? $graph->forRules($records) : AliasCatalog::Addresses->forRules($doc, $records);
			} catch (InvalidArgumentException $error) {
				$field = array_find($records, static fn(array $record): bool => str_starts_with($record['source'], '@') || str_starts_with($record['destination'], '@'));
				throw new InvalidField($field['field'], $error->getMessage());
			}
		}
		if (PortAliasBindings::required($records)) {
			$resolve = static fn(array $selected): array => $edited === AliasCatalog::Ports ? PortAliasBindings::resolve($graph, $selected)
				: AliasCatalog::Ports->forRules($doc, $selected);
			try {
				$ports = $resolve($records);
			} catch (InvalidArgumentException $error) {
				foreach ($records as $record) {
					foreach (['source_port_alias', 'destination_port_alias'] as $side) {
						try {
							$resolve([array_intersect_key($record, [$side => true, 'protocol' => true])]);
						} catch (InvalidArgumentException $sideError) {
							$field = $side === 'source_port_alias' ? $side : ($record['field'] === 'target_port_alias' ? 'target_port_alias' : 'public_port_alias');
							throw new InvalidField($field, $sideError->getMessage());
						}
					}
				}
				throw new InvalidField('forwards', $error->getMessage());
			}
		}
		return new self(array_filter(['addresses' => $addresses, 'ports' => $ports]), $records, draft: true);
	}

	public static function fromInput(array $sets, array $rows): self {
		return new self($sets, self::records($rows));
	}

	/** @return array{string,string} the first and last address of a selector as packed bytes */
	private static function addressRange(string $selector, string $family): array {
		if ($selector === 'any') {
			$width = $family === NatSelector::INET6 ? 16 : 4;
			return [str_repeat("\0", $width), str_repeat("\xff", $width)];
		}
		[$host, $prefix] = array_pad(explode('/', $selector, 2), 2, null);
		$first = $last = inet_pton($host);
		$width = strlen($first);
		for ($bit = (int)($prefix ?? 8 * $width); $bit < 8 * $width; $bit++) {
			$last[intdiv($bit, 8)] = chr(ord($last[intdiv($bit, 8)]) | (128 >> ($bit % 8)));
		}
		return [$first, $last];
	}

	/** Both interval lists are sorted by their lower bounds, including nested address prefixes. */
	private static function intersect(array $left, array $right): bool {
		$i = $j = 0;
		while (isset($left[$i], $right[$j])) {
			if (self::before($left[$i][1], $right[$j][0])) {
				++$i;
			} elseif (self::before($right[$j][1], $left[$i][0])) {
				++$j;
			} else {
				return true;
			}
		}
		return false;
	}

	private static function before(int|string $a, int|string $b): bool {
		return is_string($a) ? strcmp($a, $b) < 0 : $a < $b;
	}

	public function sourcePorts(PortForward $row, string $protocol): array {
		return $row->sourcePortAlias === null ? $row->sourceRanges() : $this->input['ports'][$row->sourcePortAlias][$protocol];
	}

	/** One null interval for a protocol without ports. */
	public function publicPorts(PortForward $row, string $protocol): array {
		if (!$row->hasPorts()) {
			return [[null, null]];
		}
		return $row->publicPortAlias === null ? [[$row->publicFirst, $row->publicLast]] : $this->input['ports'][$row->publicPortAlias][$protocol];
	}

	/** The port a target port alias stands for, its first member (1.2). */
	public function targetPort(PortForward $row, string $protocol): ?int {
		return $row->targetPortAlias === null ? null : $this->input['ports'][$row->targetPortAlias][$protocol][0][0];
	}

	public function checkReservations(array $rows): void {
		$reserved = [];
		$count = 0;
		foreach ($rows as $fields) {
			$row = PortForward::fromFields($fields);
			$protocols = $row->protocols();
			$width = [];
			foreach ($protocols as $protocol) {
				$width[$protocol] = [$row->hasPorts() ? $this->sourcePorts($row, $protocol) : self::ALL_PORTS,
					$row->hasPorts() ? $this->publicPorts($row, $protocol) : self::ALL_PORTS];
				$count += count($width[$protocol][0]) * count($width[$protocol][1]);
			}
			if ($count > self::MAX_REDIRECTS) {
				throw new InvalidField('forwards', 'Resolved port forwards exceed the ' . self::MAX_REDIRECTS . ' redirect limit.');
			}
			// Translation only forwards are first match, as in 1.2: an exception overlaps what follows it. No permission depends on them.
			if (!$row->permits()) {
				continue;
			}
			$addresses = $row->sourceAlias === null ? [self::addressRange($row->sourceAddress(), $row->family)]
				: $this->addressRanges[$row->sourceAlias][$row->family];
			$names = $row->sourceAlias === null ? [] : ($this->hostnames[$row->sourceAlias] ?? []);
			$everyone = [self::addressRange('any', $row->family)];
			$bucket = $row->family . '|' . ($row->publicVip ?? 'primary');
			foreach ($protocols as $protocol) {
				[$source, $public] = $width[$protocol];
				$others = $protocol === 'any' ? array_merge([], ...array_values($reserved[$bucket] ?? []))
					: [...($reserved[$bucket][$protocol] ?? []), ...($reserved[$bucket]['any'] ?? [])];
				foreach ($others as [$otherAddresses, $otherSource, $otherPublic, $otherNames, $wasEnabled]) {
					if (!self::intersect($public, $otherPublic) || !self::intersect($source, $otherSource)) {
						continue;
					}
					// Disabled reservations are excluded from approved generations and must stay disjoint for every future answer.
					// Enabled pairs with different unknown hosts get an exact interval comparison at check, apply and refresh.
					$uncertainReservation = ($names || $otherNames) && (!$row->enabled || !$wasEnabled);
					if ($uncertainReservation || array_intersect_key($names, $otherNames) || self::intersect($addresses, $otherAddresses)
						|| ($names && $otherAddresses === $everyone) || ($otherNames && $addresses === $everyone)) {
						throw new InvalidField($row->hasPorts() ? 'public_port' : 'protocol',
							'Another forward matches the same protocol, source and public port.');
					}
				}
				$reserved[$bucket][$protocol][] = [$addresses, $source, $public, $names, $row->enabled];
			}
		}
	}
}
