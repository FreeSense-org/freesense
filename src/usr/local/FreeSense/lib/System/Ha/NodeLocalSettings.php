<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use DOMDocument;
use DOMElement;
use FreeSense\Firewall\RuleSeparators;

/**
 * What stays on its own node inside a synchronized element: entries marked "No XMLRPC Sync", the Kea high availability
 * settings, and the captive portal and voucher settings that point at the other node. The sender leaves them out and the
 * receiver keeps its own, so a sync never removes them there.
 */
final readonly class NodeLocalSettings {
	/** element => [path to the list, entry element, marker, whether the marker is an attribute] */
	private const array LISTS = [
		'firewall' => [[], 'rule', 'no_config_sync', true],
		'port_forwards' => [[], 'forward', 'no_sync', false],
		'npt' => [[], 'mapping', 'no_sync', false],
		'nat' => [['outbound'], 'mapping', 'no_sync', false],
		'aliases' => [[], 'alias', 'nosync', false],
		'dnsmasq' => [[], 'hosts', 'nosync', false],
	];
	/** element => children of the element itself that belong to this node */
	private const array CHILDREN = ['kea' => ['ha'], 'kea6' => ['ha']];
	/** element => children of each zone that belong to this node */
	private const array ZONE_FIELDS = [
		'captiveportal' => ['enablebackwardsync', 'backwardsyncip', 'backwardsyncuser', 'backwardsyncpassword'],
		'voucher' => ['vouchersyncdbip', 'vouchersyncport', 'vouchersyncusername', 'vouchersyncpass'],
	];

	public static function applies(string $tag): bool {
		return isset(self::LISTS[$tag]) || isset(self::CHILDREN[$tag]) || isset(self::ZONE_FIELDS[$tag]);
	}

	/** A copy of the element without anything that stays on this node. */
	public static function shared(DOMElement $element): DOMElement {
		$tag = $element->tagName;
		$copy = $element->cloneNode(true);
		if (isset(self::LISTS[$tag])) {
			[$path, $entry, $marker, $attribute] = self::LISTS[$tag];
			$list = self::descend($copy, $path);
			foreach ($list === null ? [] : self::children($list, $entry) as $node) {
				if (self::marked($node, $marker, $attribute)) {
					$list->removeChild($node);
				}
			}
		}
		foreach (self::CHILDREN[$tag] ?? [] as $name) {
			foreach (self::children($copy, $name) as $node) {
				$copy->removeChild($node);
			}
		}
		if (isset(self::ZONE_FIELDS[$tag])) {
			foreach (self::children($copy) as $zone) {
				foreach (self::children($zone) as $field) {
					if (in_array($field->tagName, self::ZONE_FIELDS[$tag], true)) {
						$zone->removeChild($field);
					}
				}
			}
		}
		return $copy;
	}

	/**
	 * The element the receiver stores: the received one with the receiver's own local settings.
	 * @param ?DOMElement $own the receiver's element
	 * @param ?DOMElement $received the sender's element (null: the sender has none)
	 * @return ?DOMElement an element of $target, null when nothing is left to store
	 */
	public static function merge(DOMDocument $target, ?DOMElement $own, ?DOMElement $received): ?DOMElement {
		$result = $received === null ? null : $target->importNode(self::shared($received), true);
		if ($own === null) {
			return $result;
		}
		$tag = $own->tagName;
		if (isset(self::LISTS[$tag])) {
			return self::keepEntries($target, $own, $result, ...self::LISTS[$tag]);
		}
		foreach (self::CHILDREN[$tag] ?? [] as $name) {
			foreach (self::children($own, $name) as $node) {
				$result ??= $target->createElement($tag);
				$result->appendChild($target->importNode($node, true));
			}
		}
		if (isset(self::ZONE_FIELDS[$tag]) && $result !== null) {
			foreach (self::children($own) as $zone) {
				$kept = self::children($result, $zone->tagName)[0] ?? null;
				foreach ($kept === null ? [] : self::children($zone) as $field) {
					if (in_array($field->tagName, self::ZONE_FIELDS[$tag], true)) {
						$kept->appendChild($target->importNode($field, true));
					}
				}
			}
		}
		return $result;
	}

	/** Rule separators count the rules above them; the rules the other node does not get must not count. */
	public static function sharedSeparators(DOMElement $separators, ?DOMElement $firewall): DOMElement {
		$copy = $separators->cloneNode(true);
		$tabs = [];
		foreach ($firewall === null ? [] : self::children($firewall, 'rule') as $rule) {
			$stored = [];
			foreach (['traffic', 'interface'] as $name) {
				if ($rule->hasAttribute($name)) {
					$stored[$name] = $rule->getAttribute($name);
				}
			}
			$tabs[RuleSeparators::tabOf($stored)][] = self::marked($rule, 'no_config_sync', true);
		}
		foreach (self::children($copy, 'separator') as $separator) {
			$tab = self::children($separator, 'tab')[0] ?? null;
			$position = self::children($separator, 'position')[0] ?? null;
			if ($tab === null || $position === null) {
				continue;
			}
			$above = array_slice($tabs[$tab->textContent] ?? [], 0, max(0, (int)$position->textContent));
			$position->textContent = (string)max(0, (int)$position->textContent - count(array_filter($above)));
		}
		return $copy;
	}

	/**
	 * Put the receiver's marked entries back, each after the shared entry that preceded it there.
	 * @param list<string> $path
	 */
	private static function keepEntries(DOMDocument $target, DOMElement $own, ?DOMElement $result, array $path, string $entry, string $marker,
		bool $attribute): ?DOMElement {
		$ownList = self::descend($own, $path);
		$kept = [];
		$before = [];
		foreach ($ownList === null ? [] : self::children($ownList, $entry) as $node) {
			if (self::marked($node, $marker, $attribute)) {
				$kept[] = [$node, $before];
			} else {
				$before[] = self::identity($node);
			}
		}
		if ($kept === []) {
			return $result;
		}
		if ($result === null) {
			// The sender has no such element: keep the receiver's shape with only its own entries.
			$result = $target->importNode($own, true);
			$list = self::descend($result, $path);
			foreach (self::children($list, $entry) as $node) {
				if (!self::marked($node, $marker, $attribute)) {
					$list->removeChild($node);
				}
			}
			return $result;
		}
		$list = $result;
		foreach ($path as $name) {
			$list = self::children($list, $name)[0] ?? $list->appendChild($target->createElement($name));
		}
		$placed = [];
		foreach ($kept as [$node, $predecessors]) {
			$identity = self::identity($node);
			$byIdentity = [];
			foreach (self::children($list, $entry) as $candidate) {
				if (!in_array($candidate, $placed, true) && self::identity($candidate) === $identity) {
					$list->removeChild($candidate);
					continue;
				}
				$byIdentity[self::identity($candidate)] = $candidate;
			}
			$anchor = null;
			foreach (array_reverse($predecessors) as $predecessor) {
				if (isset($byIdentity[$predecessor])) {
					$anchor = $byIdentity[$predecessor];
					break;
				}
			}
			// With no surviving predecessor it was at the top: it stays there, after the local entries already placed there.
			$reference = $anchor !== null ? $anchor->nextSibling : (self::children($list, $entry)[0] ?? null);
			while ($reference !== null && in_array($reference, $placed, true)) {
				$reference = $reference->nextSibling;
			}
			$copy = $target->importNode($node, true);
			$reference === null ? $list->appendChild($copy) : $list->insertBefore($copy, $reference);
			$placed[] = $copy;
		}
		return $result;
	}

	private static function marked(DOMElement $entry, string $marker, bool $attribute): bool {
		if ($attribute) {
			return $entry->getAttribute($marker) === 'true';
		}
		// The pinned flag is an element whose presence counts; the 2.0 field says true or false.
		$child = self::children($entry, $marker)[0] ?? null;
		return $child !== null && trim($child->textContent) !== 'false';
	}

	private static function identity(DOMElement $entry): string {
		if ($entry->getAttribute('id') !== '') {
			return $entry->getAttribute('id');
		}
		foreach (['id', 'name'] as $name) {
			$child = self::children($entry, $name)[0] ?? null;
			if ($child !== null && $child->textContent !== '') {
				return $child->textContent;
			}
		}
		return (string)$entry->C14N();
	}

	/** @param list<string> $path */
	private static function descend(DOMElement $element, array $path): ?DOMElement {
		foreach ($path as $name) {
			$element = self::children($element, $name)[0] ?? null;
			if ($element === null) {
				return null;
			}
		}
		return $element;
	}

	/** @return list<DOMElement> */
	private static function children(DOMElement $element, ?string $name = null): array {
		$found = [];
		foreach ($element->childNodes as $child) {
			if ($child instanceof DOMElement && ($name === null || $child->tagName === $name)) {
				$found[] = $child;
			}
		}
		return $found;
	}
}
