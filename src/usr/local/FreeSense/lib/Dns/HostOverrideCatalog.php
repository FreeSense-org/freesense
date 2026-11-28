<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Only override rows affect this revision. Unbound's source order still determines the canonical PTR owner. */
final class HostOverrideCatalog {
	/** The public ID follows the primary name when earlier rows move or disappear. */
	private static function id(array $record): string {
		return substr(hash('sha256', HostOverrides::name($record)), 0, 32);
	}

	private static function entries(?DOMElement $section): array {
		$entries = $index = [];
		foreach ($section ? XmlFields::elements($section) : [] as $node) {
			if ($node->tagName !== 'hosts') {
				continue;
			}
			$record = HostOverrides::read($node);
			HostOverrides::index($index, $record);
			$entries[self::id($record)] = [$node, $record];
		}
		return $entries;
	}

	private static function revision(array $entries): string {
		return hash('sha256', json_encode(array_column($entries, 1), JSON_THROW_ON_ERROR));
	}

	public static function snapshot(DOMDocument $doc): array {
		$entries = self::entries(ResolverSettings::section($doc));
		$rows = [];
		foreach ($entries as $id => [, $row]) {
			$rows[] = ['id' => $id] + $row;
		}
		usort($rows, static fn(array $a, array $b): int => strcasecmp($a['host'], $b['host']) ?: strcasecmp($a['domain'], $b['domain']));
		return ['revision' => self::revision($entries), 'rows' => $rows];
	}

	private static function element(DOMDocument $doc, array $values): DOMElement {
		$row = $doc->createElement('hosts');
		$append = static function (DOMElement $parent, string $name, string $text) use ($doc): void {
			$child = $parent->appendChild($doc->createElement($name));
			$child->appendChild($doc->createTextNode($text));
		};
		$append($row, 'host', $values['host'] ?? '');
		$append($row, 'domain', $values['domain']);
		$append($row, 'ip', implode(',', $values['addresses']));
		$append($row, 'descr', $values['description']);
		if ($values['aliases']) {
			$aliases = $row->appendChild($doc->createElement('aliases'));
			foreach ($values['aliases'] as $alias) {
				$item = $aliases->appendChild($doc->createElement('item'));
				$append($item, 'host', $alias['host'] ?? '');
				$append($item, 'domain', $alias['domain']);
				$append($item, 'description', $alias['description']);
			}
		}
		return $row;
	}

	/** Authorized caller owns the ConfigurationStore transaction. */
	public static function change(DOMDocument $doc, string $revision, ?string $id, ?array $values): array {
		$section = ResolverSettings::section($doc);
		$entries = self::entries($section);
		if (!hash_equals(self::revision($entries), $revision) || ($id !== null && !isset($entries[$id]))) {
			throw new DomainException('Host overrides have changed. Refresh before saving.');
		}
		$previous = $id === null ? null : $entries[$id][0];
		if ($values === null) {
			if (!$previous) {
				throw new DomainException('The selected host override is unavailable.');
			}
			$previous->remove();
			unset($entries[$id]);
			return ['revision' => self::revision($entries), 'id' => $id];
		}
		$row = self::element($doc, $values);
		$record = HostOverrides::read($row);
		if (count($record['addresses']) !== count($values['addresses'])) {
			throw new InvalidField('addresses', 'Choose distinct IPv4 and IPv6 addresses.');
		}
		$names = [];
		foreach ($entries as $key => [, $other]) {
			if ($key !== $id) {
				HostOverrides::index($names, $other);
			}
		}
		HostOverrides::index($names, $record);
		if ($previous) {
			if ($entries[$id][1] !== $record) {
				$previous->replaceWith($row);
			}
			$entries[$id] = [$row, $record];
		} else {
			$section ??= $doc->documentElement->appendChild($doc->createElement('unbound'));
			$section->appendChild($row);
			$entries[] = [$row, $record];
		}
		return ['revision' => self::revision($entries), 'id' => self::id($record)];
	}
}
