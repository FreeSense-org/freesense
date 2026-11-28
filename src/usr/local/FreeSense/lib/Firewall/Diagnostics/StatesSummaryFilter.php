<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Firewall\PfListLimit;
use FreeSense\Http\ScalarInput;

/** The views and literal search of Diagnostics > States Summary. */
final readonly class StatesSummaryFilter {
	public const array VIEWS = ['source', 'destination', 'total', 'pair'];

	private function __construct(public string $view, public string $search, public string $sort, public int $limit) {}

	public static function schema(): array {
		return [
			'view' => ['type' => 'enum', 'choices' => self::VIEWS, 'default' => 'source', 'required' => false],
			'filter' => ['type' => 'string', 'format' => 'stateSearch', 'maxBytes' => 100, 'required' => false],
			'sort' => ['type' => 'enum', 'choices' => ['address', 'states'], 'default' => 'address', 'required' => false],
		] + PfListLimit::schema();
	}

	public static function fromInput(array $query): self {
		if (($query['filter'] ?? null) === '') unset($query['filter']);
		$values = ScalarInput::query($query, self::schema());
		return new self($values['view'], strtolower($values['filter'] ?? ''), $values['sort'], PfListLimit::resolve($values));
	}
}
