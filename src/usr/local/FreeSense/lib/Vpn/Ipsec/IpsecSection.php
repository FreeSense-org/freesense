<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * The stored `ipsec` section of a configuration in the 1.2 shape (element names and value semantics unchanged), read into
 * arrays the way the pinned config_get_path() presented it: an element with children becomes an array, an empty element
 * is present as '' (a set flag), repeated elements and the pinned list tags become lists. Read-only; editors change the
 * DOM directly.
 */
final readonly class IpsecSection {
	/** Elements that are lists even when they occur once. */
	public const array LIST_TAGS = ['phase1', 'phase2', 'mobilekey', 'item', 'encryption-algorithm-option', 'hash-algorithm-option', 'rule'];

	/** @var array<string,mixed> */
	public array $settings;

	public function __construct(DOMDocument $document) {
		$node = (new DOMXPath($document))->query('/*/ipsec')->item(0);
		// An empty <ipsec/> (a fresh configuration before its first phase 1, or an empty 1.2 section) reads as no settings.
		$value = $node instanceof DOMElement ? self::element($node) : [];
		$this->settings = is_array($value) ? $value : [];
	}

	/** @return array<string,mixed>|string */
	public static function element(DOMElement $element): array|string {
		$children = [];
		$counts = [];
		foreach ($element->childNodes as $child) {
			if ($child instanceof DOMElement) {
				$children[] = $child;
				$counts[$child->tagName] = ($counts[$child->tagName] ?? 0) + 1;
			}
		}
		if ($children === []) {
			return trim($element->textContent);
		}
		$out = [];
		foreach ($children as $child) {
			$value = self::element($child);
			if (in_array($child->tagName, self::LIST_TAGS, true) || $counts[$child->tagName] > 1) {
				$out[$child->tagName][] = $value;
			} else {
				$out[$child->tagName] = $value;
			}
		}
		return $out;
	}

	/** @return list<array<string,mixed>> */
	public function phase1(): array {
		return self::records($this->settings['phase1'] ?? []);
	}

	/** @return list<array<string,mixed>> */
	public function phase2(): array {
		return self::records($this->settings['phase2'] ?? []);
	}

	/** @return list<array<string,mixed>> */
	public function mobileKeys(): array {
		return self::records($this->settings['mobilekey'] ?? []);
	}

	/** @return array<string,mixed> */
	public function client(): array {
		return is_array($this->settings['client'] ?? null) ? $this->settings['client'] : [];
	}

	public function has(string $key): bool {
		return array_key_exists($key, $this->settings);
	}

	public function text(string $key, string $default = ''): string {
		$value = $this->settings[$key] ?? null;
		return is_string($value) ? $value : $default;
	}

	public function clientEnabled(): bool {
		return array_key_exists('enable', $this->client());
	}

	/** At least one enabled phase 1 (ipsec_enabled()). */
	public function enabled(): bool {
		foreach ($this->phase1() as $p1) {
			if (!array_key_exists('disabled', $p1)) {
				return true;
			}
		}
		return false;
	}

	/** @return array<string,mixed>|null */
	public function phase1ById(string $ikeid): ?array {
		foreach ($this->phase1() as $p1) {
			if (self::str($p1, 'ikeid') === $ikeid) {
				return $p1;
			}
		}
		return null;
	}

	/** @return list<array<string,mixed>> */
	public function phase2Of(string $ikeid): array {
		return array_values(array_filter($this->phase2(), static fn(array $p2): bool => self::str($p2, 'ikeid') === $ikeid));
	}

	/** @param array<string,mixed> $record */
	public static function str(array $record, string $key): string {
		$value = $record[$key] ?? '';
		return is_string($value) ? $value : '';
	}

	/** @param array<string,mixed> $record */
	public static function flag(array $record, string $key): bool {
		return array_key_exists($key, $record);
	}

	/** @return list<array<string,mixed>> */
	private static function records(mixed $value): array {
		return is_array($value) ? array_values(array_filter($value, 'is_array')) : [];
	}
}
