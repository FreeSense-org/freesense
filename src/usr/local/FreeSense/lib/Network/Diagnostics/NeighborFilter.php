<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics;

use FreeSense\Network\Routing\RouteTableFilter;
use FreeSense\Http\ScalarInput;

/** One validated ARP or NDP table query: interface, state, search text, row limit and name resolution. */
final readonly class NeighborFilter {
	public const array STATES = [
		'arp' => ['all', 'dynamic', 'permanent', 'incomplete'],
		'ndp' => ['all', 'dynamic', 'permanent', 'incomplete', 'expired'],
	];
	public const array CHECKS = [];

	private function __construct(public string $kind, public ?string $device, public string $state, public string $search,
		public int $limit, public bool $resolve) {}

	public static function schema(string $kind): array {
		return [
			'interface' => ['type' => 'string', 'format' => 'interfaceDevice', 'maxBytes' => 15, 'default' => 'all', 'required' => false],
			'state' => ['type' => 'enum', 'choices' => self::STATES[$kind], 'default' => 'all', 'required' => false],
			'filter' => ['type' => 'string', 'format' => 'stateSearch', 'maxBytes' => 100, 'required' => false],
			'limit' => ['type' => 'integer', 'min' => 1, 'max' => 1000, 'default' => 100, 'required' => false],
			'allRows' => ['type' => 'boolean', 'default' => false, 'required' => false],
			'resolve' => ['type' => 'boolean', 'default' => true, 'required' => false],
		];
	}

	/** @param array<string,string> $roles interface role (wan, lan, ...) => native device */
	public static function fromInput(string $kind, array $query, array $roles): self {
		if (($query['interface'] ?? null) === '') {
			unset($query['interface']);
		}
		$values = ScalarInput::query($query, self::schema($kind), self::CHECKS);
		$role = $values['interface'];
		return new self($kind, $role === 'all' ? null : ($roles[$role] ?? $role), $values['state'], $values['filter'] ?? '',
			$values['allRows'] ? RouteTableFilter::ALL_ROWS_LIMIT : $values['limit'], $values['resolve']);
	}

	/** Interface and state narrow the table before names are looked up. */
	public function inScope(array $row): bool {
		return ($this->device === null || $this->device === $row['device']) && ($this->state === 'all' || $this->state === $row['state']);
	}

	public function matchesSearch(array $row): bool {
		if ($this->search === '') {
			return true;
		}
		$text = implode(' ', array_filter([$row['ip'], $row['mac'], $row['host'] ?? null, $row['vendor'] ?? null, $row['device'], $row['type'] ?? null]));
		return stripos($text, $this->search) !== false;
	}
}
