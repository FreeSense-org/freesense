<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Schedules;

use DateTimeInterface;
use InvalidArgumentException;

/**
 * One time range of a schedule in the 1.2 fields: `month` and `day` (calendar dates, paired by position) or `position`
 * (weekdays, 1 = Monday), `hour` ("H:MM-H:MM" local time) and `rangedescr`. Pure: the caller supplies the local time.
 */
final readonly class TimeRange {
	/** The record members in the pinned element order. */
	public const array FIELDS = ['month', 'day', 'position', 'hour', 'rangedescr'];
	public const int MAX_LIST_BYTES = 400;
	public const int MAX_DESCRIPTION_BYTES = 200;
	private const int DAY_MINUTES = 1440;

	/**
	 * @param list<int> $months
	 * @param list<int> $days
	 * @param list<int> $weekdays
	 */
	private function __construct(private array $months, private array $days, private array $weekdays,
		private ?int $start, private ?int $stop, private array $record) {}

	public static function fromRecord(array $record): self {
		if (array_diff_key($record, array_flip(self::FIELDS)) !== []
			|| array_any($record, static fn(mixed $value): bool => !is_string($value))) {
			throw new InvalidArgumentException('A time range has unsupported fields.');
		}
		$record = array_filter($record, static fn(string $value): bool => $value !== '');
		$months = self::numbers($record['month'] ?? '', 12, 'month');
		$days = self::numbers($record['day'] ?? '', 31, 'day');
		$weekdays = self::numbers($record['position'] ?? '', 7, 'weekday');
		if ($months !== [] && $days !== [] && count($months) !== count($days)) {
			throw new InvalidArgumentException('A time range needs one day for each month of its dates.');
		}
		[$start, $stop] = self::hours($record['hour'] ?? '');
		$description = $record['rangedescr'] ?? '';
		if (strlen($description) > self::MAX_DESCRIPTION_BYTES || preg_match('/\A\P{C}*\z/u', $description) !== 1) {
			throw new InvalidArgumentException('A time range description must be one printable line of up to 200 bytes.');
		}
		$ordered = [];
		foreach (self::FIELDS as $field) {
			if (isset($record[$field])) $ordered[$field] = $record[$field];
		}
		return new self($months, $days, $weekdays, $start, $stop, $ordered);
	}

	/** The checks of the 1.2 editor on top of the stored form: what an operator may newly save. */
	public static function edited(array $record): self {
		$range = self::fromRecord($record);
		$dates = $range->months !== [] || $range->days !== [];
		if ($dates && ($range->months === [] || $range->days === [])) {
			throw new InvalidArgumentException('A date needs both its month and its day.');
		}
		if ($dates === ($range->weekdays !== [])) {
			throw new InvalidArgumentException($dates ? 'A time range has either weekdays or dates. Use one range for each.'
				: 'Select at least one day for each time range.');
		}
		foreach ($range->months as $index => $month) {
			// 2024 is a leap year: every date that can exist in some year is accepted.
			if (!checkdate($month, $range->days[$index], 2024)) {
				throw new InvalidArgumentException('A time range names a date that does not exist.');
			}
		}
		if ($range->start === null) {
			throw new InvalidArgumentException('A time range needs a start and a stop time.');
		}
		if ($range->start > $range->stop) {
			throw new InvalidArgumentException('The start time of a time range cannot be later than its stop time.');
		}
		return $range;
	}

	/** @return array<string,string> */
	public function record(): array {
		return $this->record;
	}

	/** Open from the start minute until the stop minute; a stop of "23:59" is the end of the day. */
	public function covers(DateTimeInterface $local): bool {
		$month = (int)$local->format('n');
		$day = (int)$local->format('j');
		if ($this->months !== [] && $this->days !== []) {
			// The dates are pairs, as the editor selects and lists them.
			if (!array_any($this->months, fn(int $value, int $index): bool => $value === $month && $this->days[$index] === $day)) {
				return false;
			}
		} elseif (($this->months !== [] && !in_array($month, $this->months, true))
			|| ($this->days !== [] && !in_array($day, $this->days, true))) {
			return false;
		}
		if ($this->weekdays !== [] && !in_array((int)$local->format('N'), $this->weekdays, true)) {
			return false;
		}
		if ($this->start === null) {
			return true;
		}
		$now = (int)$local->format('G') * 60 + (int)$local->format('i');
		return $now >= $this->start && $now < ($this->stop === self::DAY_MINUTES - 1 ? self::DAY_MINUTES : $this->stop);
	}

	/** @return list<string> the "month/day" dates 1.2 also matched because it checked months and days separately */
	public function crossDates(): array {
		if ($this->months === [] || $this->days === []) return [];
		$selected = [];
		foreach ($this->months as $index => $month) {
			$selected["$month/{$this->days[$index]}"] = true;
		}
		$other = [];
		foreach (array_unique($this->months) as $month) {
			foreach (array_unique($this->days) as $day) {
				if (!isset($selected["$month/$day"]) && checkdate($month, $day, 2024)) $other[] = "$month/$day";
			}
		}
		return $other;
	}

	/** @return list<int> */
	private static function numbers(string $list, int $max, string $what): array {
		if ($list === '') return [];
		if (strlen($list) > self::MAX_LIST_BYTES) {
			throw new InvalidArgumentException('A time range selects too many days. Split it into several ranges.');
		}
		$result = [];
		foreach (explode(',', trim($list, ',')) as $item) {
			if (preg_match('/\A[0-9]{1,2}\z/', $item) !== 1 || (int)$item < 1 || (int)$item > $max) {
				throw new InvalidArgumentException("A time range has an invalid $what.");
			}
			$result[] = (int)$item;
		}
		return $result;
	}

	/** @return array{?int,?int} minutes of the day */
	private static function hours(string $text): array {
		if ($text === '') return [null, null];
		if (preg_match('/\A([0-9]{1,2}):([0-9]{1,2})-([0-9]{1,2}):([0-9]{1,2})\z/', $text, $part) !== 1) {
			throw new InvalidArgumentException('A time range has an invalid time. Use H:MM-H:MM.');
		}
		$minutes = [];
		foreach ([[(int)$part[1], (int)$part[2]], [(int)$part[3], (int)$part[4]]] as [$hour, $minute]) {
			if ($minute > 59 || $hour > 24 || ($hour === 24 && $minute !== 0)) {
				throw new InvalidArgumentException('A time range has an invalid time. Use 0:00 to 23:59.');
			}
			$minutes[] = $hour * 60 + $minute;
		}
		return $minutes;
	}
}
