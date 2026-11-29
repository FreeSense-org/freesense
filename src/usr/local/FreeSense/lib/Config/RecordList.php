<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config;

use DOMDocument;
use DOMElement;
use InvalidArgumentException;

/**
 * A 1.2 list section: repeated record elements below one container, such as `dyndnses/dyndns` or `wol/wolentry`. A record
 * holds plain text fields; a flag is the presence of its element. Saving a record changes only the named fields, so fields
 * a later release adds survive an edit.
 */
final readonly class RecordList {
	public function __construct(public string $section, public string $tag, public int $maximum = 512) {}

	public function container(DOMDocument $document): ?DOMElement {
		return XmlFields::child($document->documentElement, $this->section);
	}

	/** @return list<DOMElement> */
	public function elements(DOMDocument $document): array {
		$result = [];
		foreach ($this->container($document)?->childNodes ?? [] as $node) {
			if ($node instanceof DOMElement && $node->tagName === $this->tag && $node->childElementCount > 0) {
				$result[] = $node;
			}
		}
		if (count($result) > $this->maximum) {
			throw new InvalidArgumentException("The configuration holds more than {$this->maximum} {$this->tag} entries.");
		}
		return $result;
	}

	/** @return array<string,string> field name => text of the first element of that name */
	public static function fields(DOMElement $record): array {
		$fields = [];
		foreach ($record->childNodes as $node) {
			if ($node instanceof DOMElement && !isset($fields[$node->tagName])) {
				$fields[$node->tagName] = $node->textContent;
			}
		}
		return $fields;
	}

	/** @return list<array<string,string>> */
	public function rows(DOMDocument $document): array {
		return array_map(self::fields(...), $this->elements($document));
	}

	/** Changes whenever anything in the section changes. */
	public function revision(DOMDocument $document): string {
		$container = $this->container($document);
		return hash('sha256', $this->section . "\n" . ($container === null ? '' : $container->C14N()));
	}

	public function append(DOMDocument $document): DOMElement {
		$container = $this->container($document) ?? $document->documentElement->appendChild($document->createElement($this->section));
		if (count($this->elements($document)) >= $this->maximum) {
			throw new InvalidArgumentException("No more than {$this->maximum} entries can be saved.");
		}
		return $container->appendChild($document->createElement($this->tag));
	}

	public function remove(DOMDocument $document, int $index): void {
		($this->elements($document)[$index] ?? throw new InvalidArgumentException('The entry no longer exists.'))->remove();
	}

	/**
	 * Write fields into an element: a string is stored as text (also when empty), true as an empty flag element, false or null
	 * removes the field.
	 * @param array<string,string|bool|null> $values
	 */
	public static function write(DOMElement $record, array $values): void {
		$document = $record->ownerDocument;
		foreach ($values as $name => $value) {
			$existing = [];
			foreach ($record->childNodes as $node) {
				if ($node instanceof DOMElement && $node->tagName === $name) $existing[] = $node;
			}
			if ($value === false || $value === null) {
				foreach ($existing as $node) $node->remove();
				continue;
			}
			$element = $document->createElement($name);
			if (is_string($value) && $value !== '') $element->appendChild($document->createTextNode($value));
			if ($existing === []) {
				$record->appendChild($element);
				continue;
			}
			$record->replaceChild($element, array_shift($existing));
			foreach ($existing as $node) $node->remove();
		}
	}
}
