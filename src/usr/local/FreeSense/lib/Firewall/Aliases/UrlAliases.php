<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Network\Interfaces\InterfaceGroups;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** The `url_alias` entries of the alias catalog. Names are unique across all aliases and interface groups. */
final class UrlAliases {
	public const string ELEMENT = 'url_alias';

	public static function parse(DOMElement $entry): UrlAlias {
		$one = [];
		$urls = $members = [];
		foreach (XmlFields::elements($entry) as $field) {
			$text = XmlFields::text($field, allowCdata: true);
			if ($field->tagName === 'url') {
				$urls[] = $text;
			} elseif ($field->tagName === 'member') {
				$members[] = $text;
			} elseif (in_array($field->tagName, ['name', 'type', 'updatefreq'], true) && !isset($one[$field->tagName])) {
				$one[$field->tagName] = $text;
			} else {
				throw new InvalidArgumentException('Unexpected fields in a URL alias.');
			}
		}
		$days = $one['updatefreq'] ?? null;
		if ($days !== null && preg_match('/\A[1-9][0-9]{0,2}\z/', $days) !== 1) {
			throw new InvalidArgumentException('Invalid update frequency of a URL alias.');
		}
		return UrlAlias::of($one['name'] ?? '', $one['type'] ?? '', $urls, $days === null ? null : (int)$days, $members);
	}

	/** @return array<string,array{0:UrlAlias,1:DOMElement}> by name */
	private static function nodes(DOMDocument $doc): array {
		$result = [];
		foreach ((new DOMXPath($doc))->query('/freesense/aliases/' . self::ELEMENT) as $entry) {
			$alias = self::parse($entry);
			if (isset($result[$alias->name]) || count($result) >= AddressAliases::MAX_ALIASES) {
				throw new InvalidArgumentException('Duplicate or excessive URL aliases.');
			}
			$result[$alias->name] = [$alias, $entry];
		}
		return $result;
	}

	/** @return array<string,UrlAlias> */
	public static function entries(DOMDocument $doc): array {
		return array_map(static fn(array $row): UrlAlias => $row[0], self::nodes($doc));
	}

	private static function snapshot(array $entries): array {
		ksort($entries, SORT_STRING);
		$rows = [];
		foreach ($entries as $alias) {
			$rows[] = ['name' => $alias->name, 'type' => $alias->type, 'urls' => $alias->urls, 'days' => $alias->days,
				'members' => $alias->members];
		}
		return ['revision' => hash('sha256', "freesense-url-aliases-v1\n" . json_encode($rows, JSON_THROW_ON_ERROR)), 'aliases' => $rows];
	}

	public static function draft(DOMDocument $doc): array {
		return self::snapshot(self::entries($doc));
	}

	private static function checked(DOMDocument $doc, ?string $revision): array {
		$nodes = self::nodes($doc);
		if ($revision !== null && !hash_equals(self::draft($doc)['revision'], $revision)) {
			throw new DomainException('Aliases changed. Refresh before saving.');
		}
		return $nodes;
	}

	/** Add or replace one URL alias. A null revision is the refresher storing a downloaded port list. */
	public static function put(DOMDocument $doc, ?string $revision, UrlAlias $alias): array {
		$nodes = self::checked($doc, $revision);
		if (!isset($nodes[$alias->name])) {
			foreach ((new DOMXPath($doc))->query('/freesense/aliases/*/name') as $name) {
				if (strcasecmp(trim($name->textContent), $alias->name) === 0) {
					throw new InvalidField('name', 'Another alias already uses this name.');
				}
			}
			foreach (InterfaceGroups::catalog($doc) as $group) {
				if (strcasecmp($group->name, $alias->name) === 0) {
					throw new InvalidField('name', 'An interface group already uses this name.');
				}
			}
		} elseif ($nodes[$alias->name][0]->ports() !== $alias->ports()) {
			self::requireUnused($doc, $alias->name);
		}
		$entry = $doc->createElement(self::ELEMENT);
		$add = static function (string $key, string $value) use ($doc, $entry): void {
			$entry->appendChild($doc->createElement($key))->appendChild($doc->createTextNode($value));
		};
		$add('name', $alias->name);
		$add('type', $alias->type);
		foreach ($alias->urls as $url) $add('url', $url);
		if ($alias->table()) $add('updatefreq', (string)$alias->days);
		foreach ($alias->members as $member) $add('member', $member);
		if (isset($nodes[$alias->name])) {
			$nodes[$alias->name][1]->replaceWith($entry);
		} else {
			$section = (new DOMXPath($doc))->query('/freesense/aliases')->item(0)
				?? $doc->documentElement->appendChild($doc->createElement('aliases'));
			$section->appendChild($entry);
		}
		return self::draft($doc);
	}

	public static function remove(DOMDocument $doc, string $revision, string $name): array {
		$nodes = self::checked($doc, $revision);
		if (!isset($nodes[$name])) {
			throw new InvalidField('name', 'The selected alias does not exist.');
		}
		self::requireUnused($doc, $name);
		$nodes[$name][1]->remove();
		return self::draft($doc);
	}

	private static function requireUnused(DOMDocument $doc, string $name): void {
		foreach (StoredPolicy::fromDocument($doc)['rules'] as $rule) {
			if (in_array('@' . $name, [$rule['source'] ?? null, $rule['destination'] ?? null], true)
				|| in_array($name, [$rule['source_port_alias'] ?? null, $rule['destination_port_alias'] ?? null], true)) {
				throw new InvalidField('name', 'A saved firewall rule references this alias.');
			}
		}
	}
}
