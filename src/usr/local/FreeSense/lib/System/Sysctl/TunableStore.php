<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The custom tunables in `sysctl/item` of the configuration, with the 1.2 storage rules: items sorted by name (natural order)
 * and every text stored HTML-escaped once (so a 1.2 file reads back unchanged). An item that does not pass today's validation
 * is kept in the file untouched and left out of the list.
 */
final class TunableStore {
	public const int MAX_ITEMS = 200;

	public function __construct(private readonly DOMDocument $document) {}

	/** @return list<Tunable> valid items in stored order */
	public function all(): array {
		$items = [];
		foreach ($this->nodes() as $node) {
			try {
				$items[] = $this->read($node);
			} catch (InvalidArgumentException) {
				continue;
			}
		}
		return $items;
	}

	public function find(TunableName $name): ?Tunable {
		foreach ($this->all() as $item) {
			if ($item->name->value === $name->value) {
				return $item;
			}
		}
		return null;
	}

	public function findById(string $id): ?Tunable {
		foreach ($this->all() as $item) {
			if ($item->id() === $id) {
				return $item;
			}
		}
		return null;
	}

	public function revision(): string {
		$parts = [];
		foreach ($this->nodes() as $node) {
			$parts[] = $this->raw($node, 'tunable') . "\0" . $this->raw($node, 'value') . "\0" . $this->raw($node, 'descr');
		}
		return hash('sha256', "freesense-tunables-v1\n" . implode("\n", $parts));
	}

	/** Save a new item, or replace the item named by $replaces (an edit may rename it). */
	public function put(Tunable $tunable, ?TunableName $replaces = null): void {
		$node = $replaces === null ? null : $this->nodeFor($replaces);
		if ($node === null) {
			if (count($this->nodes()) >= self::MAX_ITEMS) {
				throw new InvalidField('tunable', 'At most ' . self::MAX_ITEMS . ' custom tunables can be saved.');
			}
			$node = $this->document->createElement('item');
			$this->container(true)->appendChild($node);
		}
		foreach (['tunable' => $tunable->name->value, 'value' => $tunable->value->value, 'descr' => htmlspecialchars($tunable->description)] as $child => $text) {
			$element = XmlFields::child($node, $child);
			if ($element === null) {
				$element = $node->appendChild($this->document->createElement($child));
			}
			$element->textContent = $child === 'descr' ? $text : htmlspecialchars($text);
		}
		$this->sort();
	}

	public function remove(TunableName $name): bool {
		$node = $this->nodeFor($name);
		$node?->parentNode?->removeChild($node);
		return $node !== null;
	}

	private function sort(): void {
		$nodes = $this->nodes();
		$sorted = $nodes;
		usort($sorted, fn(DOMElement $a, DOMElement $b): int => strnatcmp($this->raw($a, 'tunable'), $this->raw($b, 'tunable')));
		if ($sorted === $nodes) {
			return;
		}
		$container = $this->container(true);
		foreach ($sorted as $node) {
			$container->appendChild($node);
		}
	}

	private function nodeFor(TunableName $name): ?DOMElement {
		foreach ($this->nodes() as $node) {
			if (htmlspecialchars_decode($this->raw($node, 'tunable')) === $name->value) {
				return $node;
			}
		}
		return null;
	}

	private function read(DOMElement $node): Tunable {
		$decode = fn(string $field): string => htmlspecialchars_decode($this->raw($node, $field));
		return new Tunable(TunableName::parse($decode('tunable')), TunableValue::parse($decode('value')), $decode('descr'));
	}

	private function raw(DOMElement $node, string $field): string {
		$child = XmlFields::child($node, $field);
		return $child === null ? '' : XmlFields::text($child);
	}

	/** @return list<DOMElement> */
	private function nodes(): array {
		$container = $this->container(false);
		$nodes = [];
		foreach ($container?->childNodes ?? [] as $child) {
			if ($child instanceof DOMElement && $child->tagName === 'item') {
				$nodes[] = $child;
			}
		}
		return $nodes;
	}

	private function container(bool $create): ?DOMElement {
		$found = (new DOMXPath($this->document))->query('/freesense/sysctl');
		if ($found->length > 1) {
			throw new InvalidArgumentException('Ambiguous tunables configuration.');
		}
		$node = $found->item(0);
		if ($node === null && $create) {
			$node = $this->document->documentElement->appendChild($this->document->createElement('sysctl'));
		}
		return $node;
	}
}
