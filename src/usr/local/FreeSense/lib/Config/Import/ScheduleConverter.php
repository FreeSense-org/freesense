<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Firewall\Schedules\Schedule;
use FreeSense\Firewall\Schedules\Schedules;
use FreeSense\Firewall\Schedules\TimeRange;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * `schedules/schedule` keeps its 1.2 element names. A schedule is converted whole or not at all: a missing time range
 * would change when the rules using it apply, and those rules are then refused by the firewall converter.
 */
final class ScheduleConverter implements SectionConverter {
	public function sections(): array {
		return ['schedules'];
	}

	public function convert(ImportContext $context): void {
		$context->schedules = [];
		foreach ($context->entries('schedules/schedule') as $entry) {
			if (!ImportContext::populated($entry)) {
				continue;
			}
			$name = ImportContext::text($entry, 'name');
			try {
				$schedule = $this->schedule($name, $entry);
				Schedules::put($context->target, Schedules::draft($context->target)['revision'], null, $schedule);
				$context->schedules[$name] = true;
			} catch (InvalidArgumentException | InvalidField $error) {
				$context->unsupported("Schedule \"$name\" is not imported: " . rtrim($error->getMessage(), '.') . '.');
				continue;
			}
			$dates = array_merge([], ...array_map(static fn(TimeRange $range): array => $range->crossDates(), $schedule->ranges));
			if ($dates !== []) {
				$shown = implode(', ', array_slice(array_values(array_unique($dates)), 0, 8));
				$context->warn("Schedule \"$name\": 1.2 also matched dates it did not list ($shown). 2.0 uses only the listed dates.");
			}
		}
	}

	private function schedule(string $name, DOMElement $entry): Schedule {
		$ranges = [];
		foreach (ImportContext::children($entry, 'timerange') as $range) {
			$record = [];
			foreach (TimeRange::FIELDS as $field) {
				$value = $field === 'rangedescr' ? ImportContext::plain(ImportContext::text($range, $field), 200) : ImportContext::text($range, $field);
				if ($value !== '') {
					$record[$field] = $value;
				}
			}
			$ranges[] = $record;
		}
		$label = ImportContext::text($entry, 'schedlabel');
		return Schedule::of($name, ImportContext::plain(ImportContext::text($entry, 'descr'), Schedule::MAX_DESCRIPTION_BYTES),
			preg_match('/\A[A-Za-z0-9_.-]{1,63}\z/', $label) === 1 ? $label : '', $ranges);
	}
}
