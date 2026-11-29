<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Schedules;

use DateTimeInterface;
use FreeSense\Firewall\Aliases\AliasGraph;
use InvalidArgumentException;

/** A named set of time ranges (1.2 `schedules/schedule`). It is active while any of its ranges covers the local time. */
final readonly class Schedule {
	public const int MAX_RANGES = 99;
	public const int MAX_DESCRIPTION_BYTES = 255;

	/** @param list<TimeRange> $ranges */
	private function __construct(public string $name, public string $description, public string $label, public array $ranges) {}

	public static function validName(mixed $name): bool {
		return is_string($name) && AliasGraph::validName($name);
	}

	/** @param list<array<string,string>> $ranges `$edited` applies the editor's checks to newly saved ranges */
	public static function of(string $name, string $description, string $label, array $ranges, bool $edited = false): self {
		if (!self::validName($name)) {
			throw new InvalidArgumentException('The name of the schedule may only consist of the characters "a-z, A-Z, 0-9 and _".');
		}
		if (strlen($description) > self::MAX_DESCRIPTION_BYTES || preg_match('/\A\P{C}*\z/u', $description) !== 1) {
			throw new InvalidArgumentException('The schedule description must be one printable line of up to 255 bytes.');
		}
		if (strlen($label) > 63 || preg_match('/\A[A-Za-z0-9_.-]*\z/', $label) !== 1) {
			throw new InvalidArgumentException('The schedule label is invalid.');
		}
		if ($ranges === [] || !array_is_list($ranges)) {
			throw new InvalidArgumentException('The schedule must have at least one time range configured.');
		}
		if (count($ranges) > self::MAX_RANGES) {
			throw new InvalidArgumentException('A schedule holds at most ' . self::MAX_RANGES . ' time ranges.');
		}
		return new self($name, $description, $label, array_map(static fn(mixed $range): TimeRange => is_array($range)
			? ($edited ? TimeRange::edited($range) : TimeRange::fromRecord($range))
			: throw new InvalidArgumentException('Each time range must be a record.'), $ranges));
	}

	public function activeAt(DateTimeInterface $local): bool {
		return array_any($this->ranges, static fn(TimeRange $range): bool => $range->covers($local));
	}

	/** @return array{name:string,descr:string,schedlabel:string,timerange:list<array<string,string>>} */
	public function record(): array {
		return ['name' => $this->name, 'descr' => $this->description, 'schedlabel' => $this->label,
			'timerange' => array_map(static fn(TimeRange $range): array => $range->record(), $this->ranges)];
	}

	/** What decides when rules are loaded: the ranges without their descriptions. */
	public function definition(): array {
		return array_map(static fn(TimeRange $range): array => array_diff_key($range->record(), ['rangedescr' => true]), $this->ranges);
	}
}
