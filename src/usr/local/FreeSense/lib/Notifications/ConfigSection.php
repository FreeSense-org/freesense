<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Notifications;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/**
 * One element of the configuration whose children are plain text or empty flags. It reads and writes only the
 * children it is asked for, so every other child and every other section stays exactly as it was.
 */
final readonly class ConfigSection {
	private function __construct(private DOMDocument $document, private ?DOMElement $element) {}

	/** An absent section reads as empty. Repeated, namespaced or attributed sections are refused. */
	public static function find(DOMDocument $document, string ...$path): self {
		return new self($document, self::walk($document, $path, false));
	}

	/** Like find, creating every missing level for a write. */
	public static function create(DOMDocument $document, string ...$path): self {
		return new self($document, self::walk($document, $path, true));
	}

	private static function walk(DOMDocument $document, array $path, bool $create): ?DOMElement {
		$node = $document->documentElement;
		foreach ($path as $name) {
			$matches = (new DOMXPath($document))->query('./*[local-name()="' . $name . '"]', $node);
			if ($matches->length > 1) throw new InvalidArgumentException('Ambiguous notification configuration.');
			$next = $matches->item(0);
			if ($next === null) {
				if (!$create) return null;
				$next = $node->appendChild($document->createElement($name));
			}
			if (!$next instanceof DOMElement || $next->namespaceURI !== null || $next->hasAttributes()) {
				throw new InvalidArgumentException('Unexpected notification configuration structure.');
			}
			$node = $next;
		}
		return $node;
	}

	public function exists(): bool {
		return $this->element !== null;
	}

	/** The text of a child, or null when it is absent. An element that holds markup is refused. */
	public function text(string $name): ?string {
		return $this->element === null ? null : XmlFields::optionalText($this->element, $name);
	}

	/** An empty element or the text true/yes/on/enabled/1 means on. An absent element, false/no/off/disabled/0, off. */
	public function flag(string $name): bool {
		$text = $this->text($name);
		return $text !== null && !in_array(strtolower(trim($text)), ['false', 'no', 'off', 'disabled', '0'], true);
	}

	public function set(string $name, string $value): void {
		$this->requireElement();
		$existing = null;
		foreach ($this->element->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === $name) {
				$existing = $child;
				break;
			}
		}
		if ($existing === null) {
			$existing = $this->element->appendChild($this->document->createElement($name));
		}
		// A new empty flag stays a self-closing element, as in the pinned configuration.
		if ($value !== '' || $existing->firstChild !== null) $existing->textContent = $value;
	}

	/** An empty value removes the child, so a blank setting leaves no empty element behind. */
	public function setOrRemove(string $name, string $value): void {
		$value === '' ? $this->remove($name) : $this->set($name, $value);
	}

	public function setFlag(string $name, bool $on): void {
		if (!$on) {
			$this->remove($name);
		} elseif (!$this->flag($name)) {
			$this->remove($name);
			$this->set($name, '');
		}
	}

	public function remove(string $name): void {
		if ($this->element === null) return;
		foreach (iterator_to_array($this->element->childNodes) as $child) {
			if ($child instanceof DOMElement && $child->tagName === $name) $this->element->removeChild($child);
		}
	}

	private function requireElement(): void {
		if ($this->element === null) throw new InvalidArgumentException('The configuration section is missing.');
	}
}
