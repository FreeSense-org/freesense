<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use FreeSense\Validation\InvalidField;

/* A numeric TCP or UDP endpoint selector with inclusive bounds. */
final readonly class PortRange {
	public const int MIN = 1;
	public const int MAX = 65535;
	private function __construct(public int $first, public int $last) {}

	public static function fromFields(array $rule, string $side, ?int $number, bool $fromXml): ?self {
		$start = $side . '_port';
		$end = $start . '_end';
		if (!array_key_exists($start, $rule) && !array_key_exists($end, $rule)) {
			return null;
		}
		$first = self::port($rule[$start] ?? null, $start, $number, $fromXml);
		$last = array_key_exists($end, $rule) ? self::port($rule[$end], $end, $number, $fromXml) : $first;
		if ($last < $first) {
			throw new InvalidField($end, ($number === null ? '' : "Rule $number ") . "$end must be at least $start.");
		}
		return new self($first, $last);
	}

	private static function port(mixed $value, string $field, ?int $number, bool $fromXml): int {
		if ($fromXml && is_string($value) && preg_match('/^[1-9][0-9]{0,4}$/D', $value)) {
			$value = (int)$value;
		}
		if (!self::validPort($value)) {
			throw new InvalidField($field, ($number === null ? '' : "Rule $number ") . "$field must be an integer between 1 and 65535.");
		}
		return $value;
	}

	public static function validPort(mixed $value): bool {
		return is_int($value) && $value >= self::MIN && $value <= self::MAX;
	}

	public function fields(string $side): array {
		$fields = [$side . '_port' => $this->first];
		if ($this->last !== $this->first) {
			$fields[$side . '_port_end'] = $this->last;
		}
		return $fields;
	}

	public function render(): string {
		return self::renderBounds($this->first, $this->last);
	}

	public function overlaps(self $other): bool {
		return $this->first <= $other->last && $other->first <= $this->last;
	}

	/** Render inclusive bounds that have passed the owning rule's port checks. */
	public static function renderBounds(int $first, int $last): string {
		return $first === $last ? " port $first" : " port $first:$last";
	}
}
