<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Http\ScalarInput;

/** Validated query for Diagnostics > Tables. Filtering precedes the display limit. */
final readonly class TableFilter {
	public const int ALL_ROWS_LIMIT = 5000;
	public const array PRESETS = [10, 50, 100, 200, 500, 1000];
	private function __construct(public ?string $table, public string $search, public int $limit) {}

	public static function schema(): array {
		return [
			'table' => ['type' => 'string', 'format' => 'pfTableName', 'maxBytes' => 30, 'required' => false],
			'filter' => ['type' => 'string', 'format' => 'stateSearch', 'maxBytes' => 100, 'required' => false],
			'limit' => ['type' => 'integer', 'min' => 1, 'max' => 1000, 'default' => 100, 'required' => false],
			'allRows' => ['type' => 'boolean', 'default' => false, 'required' => false],
		];
	}

	public static function fromInput(array $query): self {
		foreach (['table', 'filter'] as $optional) {
			if (($query[$optional] ?? null) === '') unset($query[$optional]);
		}
		$values = ScalarInput::query($query, self::schema());
		return new self($values['table'] ?? null, $values['filter'] ?? '', $values['allRows'] ? self::ALL_ROWS_LIMIT : $values['limit']);
	}

	public function matches(string $entry): bool {
		return $this->search === '' || stripos($entry, $this->search) !== false;
	}
}
