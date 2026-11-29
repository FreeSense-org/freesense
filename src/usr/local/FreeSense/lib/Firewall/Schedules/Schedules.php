<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Schedules;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\Firewall\Shaper\ShaperDocument;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The `schedules` section of config.xml in the 1.2 element names. Every method works on the caller's document; the
 * caller holds the configuration writer lock for changes.
 */
final class Schedules {
	public const int MAX = 128;

	/** @return array<string,Schedule> by name, in the 1.2 (name) order */
	public static function entries(DOMDocument $document): array {
		$section = self::section($document);
		$result = [];
		foreach ($section === null ? [] : self::children($section, 'schedule') as $node) {
			// An empty element is how 1.2 writes "no schedules".
			if (self::children($node) === []) continue;
			$ranges = [];
			foreach (self::children($node, 'timerange') as $range) {
				$record = [];
				foreach (self::children($range) as $field) {
					if (in_array($field->tagName, TimeRange::FIELDS, true)) $record[$field->tagName] = $field->textContent;
				}
				$ranges[] = $record;
			}
			$name = self::text($node, 'name');
			if (isset($result[$name])) {
				throw new InvalidArgumentException("The schedule name \"$name\" is used twice.");
			}
			$result[$name] = Schedule::of($name, self::text($node, 'descr'), self::text($node, 'schedlabel'), $ranges);
			if (count($result) > self::MAX) {
				throw new InvalidArgumentException('At most ' . self::MAX . ' schedules can be stored.');
			}
		}
		ksort($result, SORT_STRING);
		return $result;
	}

	/** @return array{revision:string,schedules:list<array<string,mixed>>} */
	public static function draft(DOMDocument $document): array {
		$records = array_values(array_map(static fn(Schedule $schedule): array => $schedule->record(), self::entries($document)));
		return ['revision' => hash('sha256', "freesense-schedules-v1\n" . json_encode($records, JSON_THROW_ON_ERROR)), 'schedules' => $records];
	}

	/** @return array<string,list<string>> the rules and limiters using each schedule, by their description, position or name */
	public static function usage(DOMDocument $document): array {
		$result = [];
		$number = 0;
		foreach (self::children($document->documentElement, 'firewall') as $section) {
			foreach (self::children($section, 'rule') as $rule) {
				$number++;
				$name = $rule->getAttribute('sched');
				if ($name !== '') $result[$name][] = $rule->getAttribute('description') ?: "rule $number";
			}
		}
		foreach (ShaperDocument::limiters($document) as $limiter) {
			foreach ($limiter->schedules() as $name) {
				$result[$name][] = "limiter {$limiter->name}";
			}
		}
		return $result;
	}

	/** Every rule, enabled or not, names an existing schedule: a missing one must never leave a rule always on. */
	public static function requireReferences(DOMDocument $document, array $rules): void {
		$names = array_filter(array_column($rules, 'sched'), static fn(mixed $name): bool => $name !== '');
		if ($names === []) return;
		$known = self::entries($document);
		foreach ($names as $name) {
			if (!isset($known[$name])) throw new InvalidArgumentException("The schedule \"$name\" of a rule does not exist.");
		}
	}

	/** @param list<string> $names every one an existing schedule */
	public static function requireNames(DOMDocument $document, array $names, string $field): void {
		if ($names === []) return;
		$known = self::entries($document);
		foreach ($names as $name) {
			if (!isset($known[$name])) throw new InvalidField($field, "The schedule \"$name\" does not exist.");
		}
	}

	/** Add a schedule, or replace the one named `$original`. A schedule in use keeps its name, as in 1.2. */
	public static function put(DOMDocument $document, string $revision, ?string $original, Schedule $schedule): array {
		self::requireRevision($document, $revision);
		$entries = self::entries($document);
		if ($original !== null && !isset($entries[$original])) {
			throw new InvalidField('original', 'The selected schedule does not exist.');
		}
		if ($schedule->name !== $original && isset($entries[$schedule->name])) {
			throw new InvalidField('name', 'A Schedule with this name already exists.');
		}
		// The 1.2 label identifies the schedule for good; a new one gets its own.
		$label = $original === null ? '' : $entries[$original]->label;
		if ($original !== null && $original !== $schedule->name) {
			if (isset(self::usage($document)[$original])) {
				throw new InvalidField('name', 'This schedule is in use so the name may not be modified!');
			}
			unset($entries[$original]);
		}
		$entries[$schedule->name] = Schedule::of($schedule->name, $schedule->description,
			$label !== '' ? $label : ($schedule->label !== '' ? $schedule->label : bin2hex(random_bytes(7))), $schedule->record()['timerange']);
		if (count($entries) > self::MAX) {
			throw new InvalidField('name', 'At most ' . self::MAX . ' schedules can be stored.');
		}
		self::write($document, $entries);
		return self::draft($document);
	}

	public static function remove(DOMDocument $document, string $revision, string $name): array {
		self::requireRevision($document, $revision);
		$entries = self::entries($document);
		if (!isset($entries[$name])) {
			throw new InvalidField('name', 'The selected schedule does not exist.');
		}
		$used = self::usage($document)[$name] ?? [];
		if ($used !== []) {
			throw new InvalidField('name', "Cannot delete schedule. Currently in use by {$used[0]}.");
		}
		unset($entries[$name]);
		self::write($document, $entries);
		return self::draft($document);
	}

	/** @param array<string,Schedule> $entries */
	private static function write(DOMDocument $document, array $entries): void {
		ksort($entries, SORT_STRING);
		$section = self::section($document);
		$replacement = $document->createElement('schedules');
		foreach ($entries as $schedule) {
			$node = $replacement->appendChild($document->createElement('schedule'));
			$record = $schedule->record();
			foreach (['name', 'descr', 'schedlabel'] as $field) {
				self::append($node, $field, $record[$field]);
			}
			foreach ($record['timerange'] as $values) {
				$range = $node->appendChild($document->createElement('timerange'));
				foreach ($values as $name => $text) {
					self::append($range, $name, $text);
				}
			}
		}
		if ($section === null) {
			$document->documentElement->appendChild($replacement);
		} else {
			$document->documentElement->replaceChild($replacement, $section);
		}
	}

	private static function append(DOMElement $parent, string $name, string $text): void {
		$element = $parent->appendChild($parent->ownerDocument->createElement($name));
		if ($text !== '') $element->appendChild($parent->ownerDocument->createTextNode($text));
	}

	private static function requireRevision(DOMDocument $document, string $revision): void {
		if (!hash_equals(self::draft($document)['revision'], $revision)) {
			throw new DomainException('The saved schedules changed.');
		}
	}

	private static function section(DOMDocument $document): ?DOMElement {
		$sections = self::children($document->documentElement, 'schedules');
		if (count($sections) > 1) {
			throw new InvalidArgumentException('Expected a single schedules section.');
		}
		return $sections[0] ?? null;
	}

	/** @return list<DOMElement> */
	private static function children(DOMElement $parent, ?string $name = null): array {
		$result = [];
		foreach ($parent->childNodes as $child) {
			if ($child instanceof DOMElement && ($name === null || $child->tagName === $name)) $result[] = $child;
		}
		return $result;
	}

	private static function text(DOMElement $parent, string $name): string {
		return (self::children($parent, $name)[0] ?? null)?->textContent ?? '';
	}
}
