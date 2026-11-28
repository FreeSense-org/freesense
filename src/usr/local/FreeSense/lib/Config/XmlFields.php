<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config;

use DOMElement;
use InvalidArgumentException;

/** Read configuration sections whose schema allows only named elements and plain text. */
final class XmlFields {
	public static function child(?DOMElement $parent, string $name): ?DOMElement {
		$found = null;
		foreach ($parent?->childNodes ?? [] as $node) {
			if (!$node instanceof DOMElement || $node->localName !== $name) continue;
			if ($found !== null || $node->namespaceURI !== null || $node->hasAttributes()) {
				throw new \InvalidArgumentException('Expected one direct configuration section.');
			}
			$found = $node;
		}
		return $found;
	}

	/** Return a single direct scalar field, or null when it is absent. */
	public static function optionalText(DOMElement $parent, string $name): ?string {
		$value = null;
		foreach ($parent->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === $name) {
				if ($value !== null) {
					throw new InvalidArgumentException('Repeated configuration field.');
				}
				$value = self::text($child, allowCdata: true);
			}
		}
		return $value;
	}

	public static function elements(DOMElement $node): array {
		$result = [];
		if ($node->namespaceURI !== null || $node->hasAttributes()) {
			throw new InvalidArgumentException('Unexpected configuration namespace or attributes.');
		}
		foreach ($node->childNodes as $child) {
			if ($child->nodeType === XML_TEXT_NODE && trim($child->nodeValue) === '') {
				continue;
			}
			if (!$child instanceof DOMElement || $child->namespaceURI !== null || $child->hasAttributes()) {
				throw new InvalidArgumentException('Unexpected configuration element structure.');
			}
			$result[] = $child;
		}
		return $result;
	}

	public static function text(DOMElement $node, bool $allowCdata = false): string {
		if ($node->namespaceURI !== null || $node->hasAttributes()) {
			throw new InvalidArgumentException('Expected a plain configuration value.');
		}
		foreach ($node->childNodes as $child) {
			if ($child->nodeType !== XML_TEXT_NODE && !($allowCdata && $child->nodeType === XML_CDATA_SECTION_NODE)) {
				throw new InvalidArgumentException('Expected a plain text configuration value.');
			}
		}
		return $node->textContent;
	}
}
