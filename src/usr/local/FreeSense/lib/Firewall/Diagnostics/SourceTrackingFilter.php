<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Firewall\PfListLimit;
use FreeSense\Http\ScalarInput;

/** A literal search over source tracking entries. The pinned page passed a regular expression to egrep. */
final readonly class SourceTrackingFilter {
	public const int MAX_ENTRIES = 1000;

	private function __construct(public string $search, public int $limit) {}

	public static function schema(): array {
		return ['filter' => ['type' => 'string', 'format' => 'stateSearch', 'maxBytes' => 100, 'required' => false]]
			+ ['limit' => ['type' => 'integer', 'min' => 1, 'max' => self::MAX_ENTRIES, 'default' => PfListLimit::DEFAULT, 'required' => false],
				'allRows' => ['type' => 'boolean', 'default' => false, 'required' => false]];
	}

	public static function fromInput(array $query): self {
		if (($query['filter'] ?? null) === '') unset($query['filter']);
		$values = ScalarInput::query($query, self::schema());
		return new self(strtolower($values['filter'] ?? ''), $values['allRows'] ? self::MAX_ENTRIES : $values['limit']);
	}
}
