<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use Closure;
use FreeSense\Http\ScalarInput;

/** The pinned pfTop options: view, sort, number of states and filter expression. */
final readonly class PfTopFilter {
	public const array VIEWS = ['default', 'label', 'long', 'queue', 'rules', 'size', 'speed', 'state', 'time'];
	public const array SORTS = ['age', 'bytes', 'dest', 'dport', 'exp', 'none', 'pkt', 'sport', 'src'];
	public const array STATES = ['50', '100', '200', '500', '1000', 'all'];
	/** Views that always list every entry and ignore the sort, limit and filter. */
	public const array WHOLE = ['queue', 'label', 'rules'];

	/** @param ?Closure(array):bool $predicate */
	private function __construct(public string $view, public string $sort, public int $limit, public ?Closure $predicate) {}

	public static function schema(): array {
		return [
			'view' => ['type' => 'enum', 'choices' => self::VIEWS, 'default' => 'default', 'required' => false],
			'filter' => ['type' => 'string', 'format' => 'stateSearch', 'maxBytes' => 100, 'required' => false],
			'sort' => ['type' => 'enum', 'choices' => self::SORTS, 'default' => 'bytes', 'required' => false],
			'states' => ['type' => 'enum', 'choices' => self::STATES, 'default' => '100', 'required' => false],
		];
	}

	public static function fromInput(array $query): self {
		if (($query['filter'] ?? null) === '') unset($query['filter']);
		$values = ScalarInput::query($query, self::schema());
		$expression = $values['filter'] ?? '';
		return new self($values['view'], $values['sort'], $values['states'] === 'all' ? 5000 : (int)$values['states'],
			$expression === '' || in_array($values['view'], self::WHOLE, true) ? null : PfTopExpression::compile($expression));
	}
}
