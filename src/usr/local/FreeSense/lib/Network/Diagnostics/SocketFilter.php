<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics;

use FreeSense\Network\Routing\RouteTableFilter;
use FreeSense\Http\ScalarInput;

/** One validated socket query: address family, listening or all sockets, protocol, search text and row limit. */
final readonly class SocketFilter {
	public const array CHECKS = [];

	private function __construct(public int $family, public bool $all, public ?string $protocol, public string $search, public int $limit) {}

	public static function schema(): array {
		return [
			'family' => ['type' => 'enum', 'choices' => ['ipv4', 'ipv6'], 'default' => 'ipv4', 'required' => false],
			'showAll' => ['type' => 'boolean', 'default' => false, 'required' => false],
			'protocol' => ['type' => 'string', 'format' => 'interfaceDevice', 'maxBytes' => 15, 'default' => 'all', 'required' => false],
			'filter' => ['type' => 'string', 'format' => 'stateSearch', 'maxBytes' => 100, 'required' => false],
			'limit' => ['type' => 'integer', 'min' => 1, 'max' => 1000, 'default' => 100, 'required' => false],
			'allRows' => ['type' => 'boolean', 'default' => false, 'required' => false],
		];
	}

	public static function fromInput(array $query): self {
		if (($query['protocol'] ?? null) === '') {
			unset($query['protocol']);
		}
		$values = ScalarInput::query($query, self::schema(), self::CHECKS);
		return new self($values['family'] === 'ipv6' ? 6 : 4, $values['showAll'], $values['protocol'] === 'all' ? null : strtolower($values['protocol']),
			$values['filter'] ?? '', $values['allRows'] ? RouteTableFilter::ALL_ROWS_LIMIT : $values['limit']);
	}

	public function matches(array $row): bool {
		if ($this->protocol !== null && $this->protocol !== $row['proto']) {
			return false;
		}
		return $this->search === '' || stripos(implode(' ', [$row['command'], $row['user'], $row['pid'], $row['proto'], $row['local'],
			$row['foreign'], $row['extra']]), $this->search) !== false;
	}
}
