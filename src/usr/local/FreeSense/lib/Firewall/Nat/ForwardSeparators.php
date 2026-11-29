<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/**
 * The labelled separators of the port forward list (1.2 `nat/separator`). `position` is the number of forwards above one. They
 * are presentation only: no compiler reads them.
 */
final class ForwardSeparators {
	public const array COLORS = ['info', 'warning', 'danger', 'success'];
	public const int MAX = 256;

	private static function section(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="forward_separators"]');
		if ($nodes->length > 1) {
			throw new InvalidArgumentException('Expected one separator catalog.');
		}
		return $nodes->item(0);
	}

	/** @return list<array{id:string,color:string,text:string,position:int}> by position */
	public static function rows(DOMDocument $doc): array {
		$rows = [];
		$section = self::section($doc);
		foreach ($section === null ? [] : XmlFields::elements($section) as $entry) {
			if ($entry->tagName !== 'separator' || count($rows) >= self::MAX) {
				throw new InvalidArgumentException('Unexpected separator entry.');
			}
			$row = [];
			foreach (XmlFields::elements($entry) as $field) {
				$row[$field->tagName] = XmlFields::text($field);
			}
			$rows[] = self::validate(['position' => preg_match('/\A(?:0|[1-9][0-9]{0,4})\z/', $row['position'] ?? '') === 1 ? (int)$row['position'] : -1]
				+ $row);
		}
		return self::ordered($rows);
	}

	public static function validate(array $row): array {
		if (array_diff(array_keys($row), ['id', 'color', 'text', 'position']) || !is_string($row['id'] ?? null)
			|| !TextFormat::Identifier128->accepts($row['id'])) {
			throw new InvalidField('id', 'Choose a valid separator.');
		}
		if (!in_array($row['color'] ?? null, self::COLORS, true)) {
			throw new InvalidField('color', 'Choose a separator color.');
		}
		if (!PortForward::validDescription($row['text'] ?? null)) {
			throw new InvalidField('text', 'Enter one line of up to 255 bytes.');
		}
		if (!is_int($row['position'] ?? null) || $row['position'] < 0 || $row['position'] > PortForwards::MAX_FORWARDS) {
			throw new InvalidField('position', 'Choose a position within the list.');
		}
		return ['id' => $row['id'], 'color' => $row['color'], 'text' => $row['text'], 'position' => $row['position']];
	}

	private static function ordered(array $rows): array {
		usort($rows, static fn(array $a, array $b): int => $a['position'] <=> $b['position']);
		return $rows;
	}

	public static function draft(DOMDocument $doc): array {
		$rows = self::rows($doc);
		return ['revision' => hash('sha256', "freesense-forward-separators-v1\n" . json_encode($rows, JSON_THROW_ON_ERROR)), 'separators' => $rows];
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

	/** Keep the separators between the same forwards when one is deleted. */
	public static function forwardRemoved(DOMDocument $doc, int $index): void {
		$rows = self::rows($doc);
		$moved = array_map(static fn(array $row): array => $row['position'] > $index ? ['position' => $row['position'] - 1] + $row : $row, $rows);
		if ($moved !== $rows) {
			self::write($doc, $moved);
		}
	}

	private static function write(DOMDocument $doc, array $rows): void {
		$section = self::section($doc);
		if ($rows === []) {
			$section?->remove();
			return;
		}
		$replacement = $doc->createElement('forward_separators');
		foreach (self::ordered($rows) as $row) {
			$entry = $replacement->appendChild($doc->createElement('separator'));
			foreach (['id', 'color', 'text', 'position'] as $key) {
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
