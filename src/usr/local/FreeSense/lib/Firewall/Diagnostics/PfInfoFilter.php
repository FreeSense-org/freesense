<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Firewall\PfListLimit;
use FreeSense\Http\ScalarInput;

/** The view and literal filters of Diagnostics > pfInfo. */
final readonly class PfInfoFilter {
	public const array VIEWS = ['counters', 'interfaces', 'limits'];

	private function __construct(public string $view, public string $search, public string $section, public string $family, public int $limit) {}

	public static function schema(): array {
		return [
			'view' => ['type' => 'enum', 'choices' => self::VIEWS, 'default' => 'counters', 'required' => false],
			'filter' => ['type' => 'string', 'format' => 'stateSearch', 'maxBytes' => 100, 'required' => false],
			'section' => ['type' => 'string', 'format' => 'stateSearch', 'maxBytes' => 64, 'required' => false],
			'family' => ['type' => 'enum', 'choices' => ['all', 'ipv4', 'ipv6'], 'default' => 'all', 'required' => false],
		] + PfListLimit::schema();
	}

	public static function fromInput(array $query): self {
		foreach (['filter', 'section'] as $optional) {
			if (($query[$optional] ?? null) === '') unset($query[$optional]);
		}
		$values = ScalarInput::query($query, self::schema());
		return new self($values['view'], strtolower($values['filter'] ?? ''), $values['section'] ?? '', $values['family'], PfListLimit::resolve($values));
	}

	public function matchesCounter(array $row): bool {
		return ($this->section === '' || $row['section'] === $this->section)
			&& ($this->search === '' || str_contains(strtolower($row['name'] . ' ' . $row['section']), $this->search));
	}

	public function matchesInterface(string $name): bool {
		return $this->search === '' || str_contains(strtolower($name), $this->search);
	}
}
