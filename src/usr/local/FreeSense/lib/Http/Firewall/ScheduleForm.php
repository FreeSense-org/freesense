<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Schedules\Schedule;
use FreeSense\Firewall\Schedules\Schedules;
use FreeSense\Firewall\Schedules\TimeRange;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * Firewall > Schedules: save or delete one schedule. A save stores the configuration only; a schedule used by an enabled
 * rule takes effect with Apply Changes, like every other firewall edit.
 */
enum ScheduleForm: string implements SystemCommand {
	case Save = 'saveSchedule';
	case Remove = 'removeSchedule';

	public const string PAGE = '/firewall/schedules';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . ($this === self::Remove ? '/remove' : '');
	}

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::RemoveSchedule : ApiPermission::EditSchedules;
	}

	public function schema(?DOMDocument $document = null): array {
		$text = static fn(bool $required, int $max, string $label, ?string $format = null): array
			=> ['type' => 'string', 'required' => $required, 'maxBytes' => $max, 'label' => $label] + ($format === null ? [] : ['format' => $format]);
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this === self::Save) {
			// Empty for a new schedule; otherwise the saved name of the schedule being changed.
			$fields['original'] = $text(false, 31, 'Saved schedule');
			$fields['name'] = $text(true, 31, 'Schedule Name', 'aliasName');
			$fields['descr'] = $text(false, Schedule::MAX_DESCRIPTION_BYTES, 'Description', 'printableLine');
			$fields['ranges'] = ['type' => 'list', 'required' => true, 'label' => 'Time ranges', 'minItems' => 1,
				'maxItems' => Schedule::MAX_RANGES, 'items' => ['type' => 'record', 'fields' => [
					'month' => $text(false, TimeRange::MAX_LIST_BYTES, 'Month'),
					'day' => $text(false, TimeRange::MAX_LIST_BYTES, 'Day'),
					'position' => $text(false, 13, 'Weekdays'),
					'hour' => $text(true, 11, 'Time'),
					'rangedescr' => $text(false, TimeRange::MAX_DESCRIPTION_BYTES, 'Range description', 'printableLine'),
				]]];
		} else {
			$fields['name'] = $text(true, 31, 'Schedule Name', 'aliasName');
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($this === self::Remove) $schema['confirmation'] = 'Delete this schedule?';
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($values, $authorize): array {
				$authorize($doc);
				if ($this === self::Remove) {
					return ['revision' => Schedules::remove($doc, $values['revision'], $values['name'])['revision']];
				}
				try {
					$schedule = Schedule::of($values['name'], $values['descr'] ?? '', '', $values['ranges'], edited: true);
				} catch (InvalidArgumentException $error) {
					// The name and description already passed their field checks: what is left concerns the time ranges.
					throw new InvalidField(Schedule::validName($values['name']) ? 'ranges' : 'name', $error->getMessage());
				}
				$original = ($values['original'] ?? '') === '' ? null : $values['original'];
				return ['revision' => Schedules::put($doc, $values['revision'], $original, $schedule)['revision'], 'name' => $schedule->name];
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'The saved schedules changed. Refresh before submitting again.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the schedule.');
		}
	}
}
