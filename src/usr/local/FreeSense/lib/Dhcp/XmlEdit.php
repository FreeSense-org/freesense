<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMElement;

/**
 * In-place edits of one pinned 1.2 configuration record: a changed field keeps its position, a new one is appended, and every
 * element the editor does not own (router advertisement fields in a dhcpdv6 interface, ISC-only options) stays byte-for-byte.
 */
final readonly class XmlEdit {
	public function __construct(private DOMElement $record) {}

	/** Set a scalar field; null removes it. */
	public function text(string $name, ?string $value): void {
		$this->replace($name, $value === null ? [] : [$value]);
	}

	/** A pinned boolean: present (empty) when set, absent otherwise. */
	public function flag(string $name, bool $set): void {
		$this->replace($name, $set ? [''] : []);
	}

	/** Repeated scalar elements, written at the position of the first old one. */
	public function repeated(string $name, array $values): void {
		$this->replace($name, array_values($values));
	}

	/** A nested record such as <range><from/><to/></range>; null removes it, an existing record keeps its unknown children. */
	public function nested(string $name, ?array $fields): void {
		$current = $this->children($name);
		if ($fields === null) {
			foreach ($current as $node) {
				$node->remove();
			}
			return;
		}
		$node = $current[0] ?? $this->record->appendChild($this->record->ownerDocument->createElement($name));
		foreach (array_slice($current, 1) as $extra) {
			$extra->remove();
		}
		$edit = new self($node);
		foreach ($fields as $field => $value) {
			$edit->text($field, $value);
		}
	}

	/** @return list<DOMElement> */
	public function children(string $name): array {
		$result = [];
		foreach ($this->record->childNodes as $node) {
			if ($node instanceof DOMElement && $node->tagName === $name) {
				$result[] = $node;
			}
		}
		return $result;
	}

	private function replace(string $name, array $values): void {
		$current = $this->children($name);
		$document = $this->record->ownerDocument;
		$anchor = $current[0] ?? null;
		foreach ($values as $index => $value) {
			$existing = $current[$index] ?? null;
			if ($existing !== null && $existing->childElementCount === 0) {
				if ($existing->textContent !== $value) {
					$existing->textContent = $value;
				}
				$anchor = $existing;
				continue;
			}
			$node = $document->createElement($name);
			if ($value !== '') {
				$node->textContent = $value;
			}
			if ($existing !== null) {
				$existing->replaceWith($node);
			} elseif ($anchor !== null) {
				$anchor->after($node);
			} else {
				$this->record->appendChild($node);
			}
			$anchor = $node;
		}
		foreach (array_slice($current, count($values)) as $extra) {
			$extra->remove();
		}
	}
}
