<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

use DOMDocument;
use DOMElement;
use InvalidArgumentException;

/**
 * Read and write the `shaper` (ALTQ) and `dnshaper` (limiter) sections of config.xml in the 1.2 element names. Every
 * method works on the caller's document; writers hold the configuration lock.
 */
final class ShaperDocument {
	public const int MAX_INTERFACES = 128;
	public const int MAX_LIMITERS = 256;

	/** @return array<string,AltqShaper> by interface role, in saved order */
	public static function shapers(DOMDocument $document): array {
		$result = [];
		foreach (self::elements(self::section($document, 'shaper'), 'queue') as $node) {
			$role = self::text($node, 'interface');
			if ($role === '') continue;
			if (isset($result[$role])) {
				throw new InvalidArgumentException("The interface \"$role\" has two traffic shaper trees.");
			}
			$result[$role] = new AltqShaper($role, self::queue($node, $role, 0));
			if (count($result) > self::MAX_INTERFACES) {
				throw new InvalidArgumentException('Too many shaped interfaces.');
			}
		}
		return $result;
	}

	/** @return array<string,Limiter> pipes by name, in saved order */
	public static function limiters(DOMDocument $document): array {
		$result = [];
		foreach (self::elements(self::section($document, 'dnshaper'), 'queue') as $node) {
			$name = self::text($node, 'name');
			if ($name === '') continue;
			if (isset($result[$name])) {
				throw new InvalidArgumentException("The limiter name \"$name\" is used twice.");
			}
			$result[$name] = self::limiter($node, true);
			if (count($result) > self::MAX_LIMITERS) {
				throw new InvalidArgumentException('Too many limiters.');
			}
		}
		return $result;
	}

	public static function revision(DOMDocument $document): string {
		$trees = array_map(static fn(AltqShaper $shaper): array => $shaper->root->record(), self::shapers($document));
		$pipes = array_map(static fn(Limiter $limiter): array => $limiter->record(), self::limiters($document));
		return hash('sha256', "freesense-shaper-v1\n" . json_encode([$trees, $pipes], JSON_THROW_ON_ERROR));
	}

	/** @param array<string,AltqShaper> $shapers */
	public static function writeShapers(DOMDocument $document, array $shapers): void {
		$replacement = $document->createElement('shaper');
		foreach ($shapers as $shaper) {
			self::writeQueue($document, $replacement, $shaper->root, $shaper->interface);
		}
		self::replace($document, 'shaper', $replacement, $shapers === []);
	}

	/** @param array<string,Limiter> $limiters */
	public static function writeLimiters(DOMDocument $document, array $limiters): void {
		$replacement = $document->createElement('dnshaper');
		foreach ($limiters as $limiter) {
			self::writeLimiter($document, $replacement, $limiter);
		}
		self::replace($document, 'dnshaper', $replacement, $limiters === []);
	}

	public static function queue(DOMElement $node, string $name, int $depth): AltqQueue {
		if ($depth > 8) {
			throw new InvalidArgumentException('The traffic shaper queues are nested too deeply.');
		}
		$values = [];
		foreach (AltqQueue::FLAGS as $flag) {
			if (self::text($node, $flag) !== '') $values[$flag] = 'on';
		}
		foreach (AltqQueue::TEXTS as $field) {
			if (($value = self::text($node, $field)) !== '') $values[$field] = $value;
		}
		$curves = [];
		foreach (AltqQueue::CURVES as $curve) {
			if (self::text($node, $curve) === '') continue;
			$curves[$curve] = ['m1' => self::text($node, $curve . '1'), 'd' => self::text($node, $curve . '2'), 'm2' => self::text($node, $curve . '3')];
		}
		$children = [];
		foreach (self::elements($node, 'queue') as $child) {
			$childName = self::text($child, 'name');
			if ($childName !== '') $children[] = self::queue($child, $childName, $depth + 1);
		}
		return new AltqQueue($name, $values, $curves, $children);
	}

	public static function limiter(DOMElement $node, bool $pipe): Limiter {
		$values = [];
		foreach ([...Limiter::TEXTS, ...DummynetCatalog::elements()] as $field) {
			if (($value = self::text($node, $field)) !== '') $values[$field] = $value;
		}
		foreach (['enabled', ...DummynetCatalog::SWITCHES] as $flag) {
			if (self::text($node, $flag) !== '') $values[$flag] = 'on';
		}
		$bandwidth = $queues = [];
		if ($pipe) {
			$items = self::elements(self::elements($node, 'bandwidth')[0] ?? null, 'item');
			foreach ($items as $item) {
				$bandwidth[] = ['bw' => self::text($item, 'bw'), 'burst' => self::text($item, 'burst'),
					'bwscale' => self::text($item, 'bwscale') ?: 'b', 'bwsched' => self::text($item, 'bwsched') ?: 'none'];
			}
			foreach (self::elements($node, 'queue') as $child) {
				if (self::text($child, 'name') !== '') $queues[] = self::limiter($child, false);
			}
		}
		$number = self::text($node, 'number');
		return new Limiter(self::text($node, 'name'), preg_match('/\A[1-9][0-9]{0,5}\z/', $number) === 1 ? (int)$number : 0,
			$pipe, $values, $bandwidth, $queues);
	}

	private static function writeQueue(DOMDocument $document, DOMElement $parent, AltqQueue $queue, string $interface): void {
		$node = $parent->appendChild($document->createElement('queue'));
		self::append($node, 'interface', $interface);
		self::append($node, 'name', $queue->name);
		foreach ($queue->values as $field => $value) {
			self::append($node, (string)$field, $value);
		}
		foreach ($queue->curves as $curve => $members) {
			self::append($node, $curve, 'on');
			foreach (['1' => 'm1', '2' => 'd', '3' => 'm2'] as $suffix => $member) {
				if ($members[$member] !== '') self::append($node, $curve . $suffix, $members[$member]);
			}
		}
		foreach ($queue->children as $child) {
			self::writeQueue($document, $node, $child, $interface);
		}
	}

	private static function writeLimiter(DOMDocument $document, DOMElement $parent, Limiter $limiter): void {
		$node = $parent->appendChild($document->createElement('queue'));
		self::append($node, 'name', $limiter->name);
		self::append($node, 'number', (string)$limiter->number);
		foreach ($limiter->values as $field => $value) {
			self::append($node, (string)$field, $value);
		}
		if (!$limiter->pipe) return;
		$list = $node->appendChild($document->createElement('bandwidth'));
		foreach ($limiter->bandwidth as $entry) {
			$item = $list->appendChild($document->createElement('item'));
			foreach ($entry as $field => $value) {
				if ($value !== '') self::append($item, $field, $value);
			}
		}
		foreach ($limiter->queues as $queue) {
			self::writeLimiter($document, $node, $queue);
		}
	}

	private static function replace(DOMDocument $document, string $name, DOMElement $replacement, bool $empty): void {
		$section = self::section($document, $name);
		if ($section !== null) {
			if ($empty) $document->documentElement->removeChild($section);
			else $document->documentElement->replaceChild($replacement, $section);
		} elseif (!$empty) {
			$document->documentElement->appendChild($replacement);
		}
	}

	private static function section(DOMDocument $document, string $name): ?DOMElement {
		$sections = self::elements($document->documentElement, $name);
		if (count($sections) > 1) {
			throw new InvalidArgumentException("Expected a single $name section.");
		}
		return $sections[0] ?? null;
	}

	/** @return list<DOMElement> */
	private static function elements(?DOMElement $parent, string $name): array {
		$result = [];
		foreach ($parent?->childNodes ?? [] as $child) {
			if ($child instanceof DOMElement && $child->tagName === $name) $result[] = $child;
		}
		return $result;
	}

	private static function text(DOMElement $parent, string $name): string {
		return trim((self::elements($parent, $name)[0] ?? null)?->textContent ?? '');
	}

	private static function append(DOMElement $parent, string $name, string $value): void {
		$element = $parent->appendChild($parent->ownerDocument->createElement($name));
		if ($value !== '') $element->appendChild($parent->ownerDocument->createTextNode($value));
	}
}
