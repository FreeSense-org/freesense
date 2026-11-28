<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use FreeSense\Http\ScalarInput;

/** Validated query for Diagnostics > System Activity. Filtering precedes the display limit. */
final readonly class ActivityFilter {
	public const int ALL_ROWS_LIMIT = 999;
	public const array PRESETS = [10, 50, 100, 200, 500];
	private function __construct(public string $search, public string $busy, public int $limit) {}

	public static function schema(): array {
		return [
			'filter' => ['type' => 'string', 'format' => 'stateSearch', 'maxBytes' => 100, 'required' => false],
			'busy' => ['type' => 'enum', 'choices' => ['all', 'yes', 'no'], 'default' => 'all', 'required' => false],
			'limit' => ['type' => 'integer', 'min' => 1, 'max' => self::ALL_ROWS_LIMIT, 'default' => 500, 'required' => false],
			'allRows' => ['type' => 'boolean', 'default' => false, 'required' => false],
		];
	}

	public static function fromInput(array $query): self {
		$values = ScalarInput::query($query, self::schema());
		return new self($values['filter'] ?? '', $values['busy'], $values['allRows'] ? self::ALL_ROWS_LIMIT : $values['limit']);
	}

	public function matches(array $row): bool {
		if ($this->busy !== 'all' && ($row['cpu'] > 0) !== ($this->busy === 'yes')) return false;
		return $this->search === '' || stripos($row['pid'] . ' ' . $row['user'] . ' ' . $row['state'] . ' ' . $row['command'], $this->search) !== false;
	}
}
