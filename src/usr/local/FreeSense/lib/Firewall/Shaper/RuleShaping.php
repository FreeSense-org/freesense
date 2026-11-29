<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The traffic shaper fields of one firewall rule in the 1.2 names: Ackqueue / Queue, In / Out pipe, and the marker of a
 * rule a shaper wizard created. Whether the names exist is checked against the whole configuration (ShaperReferences).
 */
final readonly class RuleShaping {
	public const array FIELDS = ['defaultqueue', 'ackqueue', 'dnpipe', 'pdnpipe'];

	private function __construct(public ?string $queue, public ?string $ackQueue, public ?string $in, public ?string $out, public bool $wizard) {}

	public static function fieldSchema(): array {
		$schema = ['wizard' => ['type' => 'boolean', 'required' => false]];
		foreach (self::FIELDS as $field) {
			$schema[$field] = ['type' => 'string', 'maxBytes' => 63, 'required' => false];
		}
		return $schema;
	}

	/** @return array<string,string> the queue and limiter names a rule record sets */
	public static function names(array $rule): array {
		return array_filter(array_intersect_key($rule, array_flip(self::FIELDS)), static fn(mixed $name): bool => is_string($name) && $name !== '');
	}

	public static function fromFields(array $rule, bool $local, int $number): ?self {
		$values = [];
		foreach (self::FIELDS as $field) {
			$value = $rule[$field] ?? '';
			if ($value === '') continue;
			if (!is_string($value) || preg_match(AltqShaper::NAME, $value) !== 1) {
				throw new InvalidArgumentException("Rule $number $field must name a queue or limiter.");
			}
			$values[$field] = $value;
		}
		$wizard = $rule['wizard'] ?? false;
		if (!is_bool($wizard)) {
			throw new InvalidArgumentException("Rule $number wizard must be true or false.");
		}
		if ($values === [] && !$wizard) return null;
		if ($local) {
			throw new InvalidArgumentException("Rule $number queues and limiters belong to ordinary and floating rules.");
		}
		if (isset($values['ackqueue'])) {
			if (!isset($values['defaultqueue'])) {
				throw new InvalidField('ackqueue', "Rule $number: a queue must be selected when an acknowledge queue is also selected.");
			}
			if ($values['ackqueue'] === $values['defaultqueue']) {
				throw new InvalidField('ackqueue', "Rule $number: acknowledge queue and queue cannot be the same.");
			}
		}
		if (isset($values['pdnpipe'])) {
			if (!isset($values['dnpipe'])) {
				throw new InvalidField('pdnpipe', "Rule $number: a limiter must be selected for the In direction before selecting one for Out too.");
			}
			if ($values['pdnpipe'] === $values['dnpipe']) {
				throw new InvalidField('pdnpipe', "Rule $number: In and Out limiter cannot be the same.");
			}
			if (($rule['traffic'] ?? null) === 'floating' && ($rule['direction'] ?? 'any') === 'any') {
				throw new InvalidField('pdnpipe', "Rule $number: limiters can not be used in floating rules without choosing a direction.");
			}
		}
		return new self($values['defaultqueue'] ?? null, $values['ackqueue'] ?? null, $values['dnpipe'] ?? null, $values['pdnpipe'] ?? null, $wizard);
	}

	/** @return array<string,string|bool> */
	public function record(): array {
		return array_filter(['defaultqueue' => $this->queue, 'ackqueue' => $this->ackQueue, 'dnpipe' => $this->in, 'pdnpipe' => $this->out])
			+ ($this->wizard ? ['wizard' => true] : []);
	}
}
