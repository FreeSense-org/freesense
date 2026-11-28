<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use FreeSense\Firewall\Nat\PortForward;
use DOMDocument;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Resolve address and port selectors against one catalog snapshot, including disabled reservations. */
final readonly class ForwardAliases {
	public ?AliasTables $tables;
	private array $hostnames;
	private array $addressRanges;
	private const int MAX_REDIRECTS = 4096;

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
			$ipv4 = [];
			foreach ($members as $member) {
				if (IpLiteral::ipv4HostOrNetwork($member) !== null) {
					$ipv4[] = self::addressRange($member);
				} elseif (isset($expressions[$name]) && AddressAliases::hostname($member) !== null) {
					$names[$name][$member] = true;
				}
			}
			if (!$ipv4 && !isset($names[$name])) {
				throw new InvalidField('source', "Source alias $name requires an IPv4 member for this forward.");
			}
			sort($ipv4, SORT_REGULAR);
			$ranges[$name] = $ipv4;
		}
		$this->addressRanges = $ranges;
		$this->hostnames = $names;
	}

	private static function records(array $rows): array {
		$result = [];
		foreach ($rows as $row) {
			if (!isset($row['public_port_alias'])
				&& !isset($row['source_port_alias']) && !str_starts_with($row['source'] ?? '', '@')) {
				continue;
			}
			$record = ['source' => $row['source'] ?? 'any', 'destination' => 'any', 'protocol' => $row['protocol']];
			foreach (['source_port_alias' => 'source_port_alias', 'public_port_alias' => 'destination_port_alias'] as $key => $field) {
				if (isset($row[$key])) {
					$record[$field] = $row[$key];
				}
			}
			$result[] = $record;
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
				throw new InvalidField('source', $error->getMessage());
			}
		}
		if (PortAliasBindings::required($records)) {
			$resolve = static fn(array $selected): array => $edited === AliasCatalog::Ports ? PortAliasBindings::resolve($graph, $selected)
				: AliasCatalog::Ports->forRules($doc, $selected);
			try {
				$ports = $resolve($records);
			} catch (InvalidArgumentException $error) {
				foreach (['source_port_alias', 'destination_port_alias'] as $side) {
					try {
						$resolve(array_map(static fn(array $record): array => array_intersect_key($record, [$side => true, 'protocol' => true]), $records));
					} catch (InvalidArgumentException $sideError) {
						throw new InvalidField($side === 'source_port_alias' ? $side : 'public_port_alias', $sideError->getMessage());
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

	private static function addressRange(string $selector): array {
		if ($selector === 'any') {
			return [0, 0xffffffff];
		}
		[$host, $prefix] = array_pad(explode('/', $selector, 2), 2, '32');
		$first = ip2long($host);
		return [$first, $first + (1 << (32 - (int)$prefix)) - 1];
	}

	/** Both interval lists are sorted by their lower bounds, including nested address prefixes. */
	private static function intersect(array $left, array $right): bool {
		$i = $j = 0;
		while (isset($left[$i], $right[$j])) {
			if ($left[$i][1] < $right[$j][0]) {
				++$i;
			} elseif ($right[$j][1] < $left[$i][0]) {
				++$j;
			} else {
				return true;
			}
		}
		return false;
	}

	public function sourcePorts(PortForward $row, string $protocol): array {
		return $row->sourcePortAlias === null ? $row->sourceRanges() : $this->input['ports'][$row->sourcePortAlias][$protocol];
	}

	public function publicPorts(PortForward $row, string $protocol): array {
		return $row->publicPortAlias === null ? [[$row->publicFirst, $row->publicLast]] : $this->input['ports'][$row->publicPortAlias][$protocol];
	}

	public function checkReservations(array $rows): void {
		$reserved = [];
		$count = 0;
		foreach ($rows as $fields) {
			$row = PortForward::fromFields($fields);
			$addresses = $row->sourceAlias === null ? [self::addressRange($row->sourceAddress())] : $this->addressRanges[$row->sourceAlias];
			$names = $row->sourceAlias === null ? [] : ($this->hostnames[$row->sourceAlias] ?? []);
			foreach ($row->protocols() as $protocol) {
				$source = $this->sourcePorts($row, $protocol);
				$public = $this->publicPorts($row, $protocol);
				$count += count($source) * count($public);
				if ($count > self::MAX_REDIRECTS) {
					throw new InvalidField('forwards', 'Resolved port forwards exceed the 4096 redirect limit.');
				}
				foreach ($reserved[$row->publicVip ?? 'primary'][$protocol] ?? [] as [$otherAddresses, $otherSource, $otherPublic, $otherNames, $wasEnabled]) {
					if (!self::intersect($public, $otherPublic) || !self::intersect($source, $otherSource)) continue;
					// Disabled reservations are excluded from approved generations and must stay disjoint for every future answer.
					// Enabled pairs with different unknown hosts get an exact interval comparison at check, apply and refresh.
					$uncertainReservation = ($names || $otherNames) && (!$row->enabled || !$wasEnabled);
					if ($uncertainReservation || array_intersect_key($names, $otherNames) || self::intersect($addresses, $otherAddresses)
						|| ($names && in_array([0,0xffffffff], $otherAddresses, true))
						|| ($otherNames && in_array([0,0xffffffff], $addresses, true))) {
						throw new InvalidField('public_port', 'Another forward matches the same protocol, source and public port.');
					}
				}
				$reserved[$row->publicVip ?? 'primary'][$protocol][] = [$addresses, $source, $public, $names, $row->enabled];
			}
		}
	}
}
