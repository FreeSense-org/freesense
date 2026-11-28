<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * Small DOM helpers for the IPsec editors. They write the 1.2 shapes: a text setting is an element with text (an empty
 * string is an empty element, as 1.2 stored it), a set flag is an empty element, a cleared flag or an unset value is no
 * element. Changing a record keeps unknown children (preserved for later capabilities) after the known ones.
 */
final class IpsecDom {
	public static function section(DOMDocument $document): DOMElement {
		$node = (new DOMXPath($document))->query('/*/ipsec')->item(0);
		if ($node instanceof DOMElement) {
			return $node;
		}
		$node = $document->createElement('ipsec');
		$document->documentElement->appendChild($node);
		return $node;
	}

	/** @return list<DOMElement> */
	public static function children(DOMElement $parent, string $name): array {
		$out = [];
		foreach ($parent->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === $name) {
				$out[] = $child;
			}
		}
		return $out;
	}

	public static function child(DOMElement $parent, string $name): ?DOMElement {
		return self::children($parent, $name)[0] ?? null;
	}

	public static function text(DOMElement $parent, string $name): string {
		$child = self::child($parent, $name);
		return $child === null ? '' : trim($child->textContent);
	}

	public static function has(DOMElement $parent, string $name): bool {
		return self::child($parent, $name) !== null;
	}

	/** Set (string), flag (true: empty element) or remove (null or false) a direct child; keeps its position when present. */
	public static function set(DOMElement $parent, string $name, string|bool|null $value): void {
		$existing = self::children($parent, $name);
		if ($value === null || $value === false) {
			foreach ($existing as $node) {
				$parent->removeChild($node);
			}
			return;
		}
		$node = $parent->ownerDocument->createElement($name);
		if (is_string($value) && $value !== '') {
			$node->appendChild($parent->ownerDocument->createTextNode($value));
		}
		if ($existing === []) {
			$parent->appendChild($node);
			return;
		}
		$parent->replaceChild($node, $existing[0]);
		foreach (array_slice($existing, 1) as $extra) {
			$parent->removeChild($extra);
		}
	}

	/**
	 * Rebuild a record element from an ordered list of [name, value] pairs (value: string, true flag, list of nested pairs
	 * for a sub-element, or null to leave out), keeping unknown existing children after the known ones.
	 * @param list<array{0:string,1:mixed}> $pairs
	 * @param list<string> $managed element names this editor owns (removed when not in $pairs)
	 */
	public static function rebuild(DOMElement $record, array $pairs, array $managed): void {
		$keep = [];
		foreach (iterator_to_array($record->childNodes) as $child) {
			if ($child instanceof DOMElement && !in_array($child->tagName, $managed, true)) {
				$keep[] = $child;
			}
			$record->removeChild($child);
		}
		foreach ($pairs as [$name, $value]) {
			self::append($record, $name, $value);
		}
		foreach ($keep as $child) {
			$record->appendChild($child);
		}
	}

	public static function append(DOMElement $parent, string $name, mixed $value): void {
		if ($value === null || $value === false) {
			return;
		}
		$node = $parent->ownerDocument->createElement($name);
		if (is_array($value)) {
			foreach ($value as [$childName, $childValue]) {
				self::append($node, $childName, $childValue);
			}
		} elseif (is_string($value) && $value !== '') {
			$node->appendChild($parent->ownerDocument->createTextNode($value));
		}
		$parent->appendChild($node);
	}

	/** Insert a new record after the last sibling of the same name (1.2 appended to the list), else at the end. */
	public static function insert(DOMElement $section, string $name): DOMElement {
		$node = $section->ownerDocument->createElement($name);
		$siblings = self::children($section, $name);
		$last = end($siblings);
		if ($last instanceof DOMElement && $last->nextSibling !== null) {
			$section->insertBefore($node, $last->nextSibling);
		} else {
			$section->appendChild($node);
		}
		return $node;
	}
}
