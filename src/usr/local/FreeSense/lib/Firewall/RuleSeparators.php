<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/**
 * The labelled separators of the rule tabs (1.2 `filter/separator/<interface>`). `tab` is the list a separator belongs to and
 * `position` the number of that tab's rules above it. They are presentation only: no compiler reads them.
 */
final class RuleSeparators {
	public const array COLORS = ['info', 'warning', 'danger', 'success'];
	public const int MAX = 512;
	public const string FLOATING = 'floating';

	public static function validTab(string $tab): bool {
		return $tab === self::FLOATING || InterfaceBinding::validRole($tab) || GroupLinks::validSelector($tab) || IngressLinks::builtin($tab);
	}

	/** The tab a stored rule is listed on. */
	public static function tabOf(array $rule): string {
		return ($rule['traffic'] ?? null) === 'floating' ? self::FLOATING : (string)($rule['interface'] ?? 'lan');
	}

	private static function section(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="rule_separators"]');
		if ($nodes->length > 1) {
			throw new InvalidArgumentException('Expected one rule separator catalog.');
		}
		return $nodes->item(0);
	}

	/** @return list<array{id:string,tab:string,color:string,text:string,position:int}> in stored order */
	public static function rows(DOMDocument $doc): array {
		$rows = [];
		$section = self::section($doc);
		foreach ($section === null ? [] : XmlFields::elements($section) as $entry) {
			if ($entry->tagName !== 'separator' || count($rows) >= self::MAX) {
				throw new InvalidArgumentException('Unexpected rule separator entry.');
			}
			$row = [];
			foreach (XmlFields::elements($entry) as $field) {
				$row[$field->tagName] = XmlFields::text($field);
			}
			$row['position'] = preg_match('/\A(?:0|[1-9][0-9]{0,4})\z/', $row['position'] ?? '') === 1 ? (int)$row['position'] : -1;
			$rows[] = self::validate($row);
		}
		return $rows;
	}

	public static function validate(array $row): array {
		if (array_diff(array_keys($row), ['id', 'tab', 'color', 'text', 'position']) || !is_string($row['id'] ?? null)
			|| !TextFormat::Identifier128->accepts($row['id'])) {
			throw new InvalidField('id', 'Choose a valid separator.');
		}
		if (!is_string($row['tab'] ?? null) || !self::validTab($row['tab'])) {
			throw new InvalidField('tab', 'Choose the rule tab of the separator.');
		}
		if (!in_array($row['color'] ?? null, self::COLORS, true)) {
			throw new InvalidField('color', 'Choose a separator color.');
		}
		if (!is_string($row['text'] ?? null) || strlen($row['text']) > 255 || !TextFormat::PrintableLine->accepts($row['text']) || trim($row['text']) === '') {
			throw new InvalidField('text', 'Enter one line of up to 255 bytes.');
		}
		if (!is_int($row['position'] ?? null) || $row['position'] < 0 || $row['position'] > Activation\PolicyPreview::MAX_RULES) {
			throw new InvalidField('position', 'Choose a position within the list.');
		}
		return ['id' => $row['id'], 'tab' => $row['tab'], 'color' => $row['color'], 'text' => $row['text'], 'position' => $row['position']];
	}

	public static function draft(DOMDocument $doc): array {
		$rows = self::rows($doc);
		return ['revision' => hash('sha256', "freesense-rule-separators-v1\n" . json_encode($rows, JSON_THROW_ON_ERROR)), 'separators' => $rows];
	}

	public static function replace(DOMDocument $doc, string $revision, array $rows): array {
		if (!hash_equals(self::draft($doc)['revision'], $revision)) {
			throw new DomainException('The separators changed. Refresh before saving.');
		}
		if (count($rows) > self::MAX) {
			throw new InvalidField('text', 'At most ' . self::MAX . ' separators are kept.');
		}
		self::write($doc, array_map(self::validate(...), array_values($rows)));
		return self::draft($doc);
	}

	/**
	 * Keep each separator between the same rules when rules are added or removed (1.2 shift_separators). A pure reorder
	 * leaves the positions, as a separator has a place of its own.
	 * @param list<array> $before saved rules before the change
	 * @param list<array> $after saved rules after it
	 */
	public static function follow(DOMDocument $doc, array $before, array $after): void {
		if (self::section($doc) === null) return;
		$tabs = static function (array $rules): array {
			$result = [];
			foreach ($rules as $rule) {
				$result[self::tabOf($rule)][] = $rule['id'];
			}
			return $result;
		};
		$old = $tabs($before);
		$new = $tabs($after);
		$rows = self::rows($doc);
		$moved = $rows;
		foreach ($moved as $index => $row) {
			$was = $old[$row['tab']] ?? [];
			$now = $new[$row['tab']] ?? [];
			if (count($was) === count($now) && array_diff($was, $now) === []) continue;
			$above = array_flip(array_slice($was, 0, $row['position']));
			$known = array_flip($was);
			$position = 0;
			$below = null;
			foreach ($now as $at => $id) {
				if (isset($above[$id])) $position = $at + 1;
				elseif (isset($known[$id])) $below ??= $at;
			}
			$moved[$index]['position'] = $below ?? $position;
		}
		if ($moved !== $rows) self::write($doc, $moved);
	}

	private static function write(DOMDocument $doc, array $rows): void {
		$section = self::section($doc);
		if ($rows === []) {
			$section?->remove();
			return;
		}
		$replacement = $doc->createElement('rule_separators');
		foreach ($rows as $row) {
			$entry = $replacement->appendChild($doc->createElement('separator'));
			foreach (['id', 'tab', 'color', 'text', 'position'] as $key) {
				$entry->appendChild($doc->createElement($key))->appendChild($doc->createTextNode((string)$row[$key]));
			}
		}
		if ($section === null) {
			$doc->documentElement->appendChild($replacement);
		} else {
			$section->parentNode->replaceChild($replacement, $section);
		}
	}
}
