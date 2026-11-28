<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/** Own one marked read-only API key and its virtual, passwordless status-reader identity. */
final class PairedStatusKey {
	private const string OWNER = 'freesense-console-status';
	private const string MARK = 'physical-lan-pairing';
	private const array OWNER_FIELDS = ['name' => [self::OWNER], 'managed' => [self::MARK], 'scope' => ['user'],
		'priv' => ['page-status-interfaces', 'page-system-restapi-keys']];

	private static function section(DOMDocument $doc, string $name, bool $create = false): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()=' . DOMXPath::quote($name) . ']');
		$node = $nodes->item(0);
		if ($nodes->length > 1 || ($node !== null && $node->namespaceURI !== null)) {
			throw new InvalidArgumentException('Ambiguous API configuration section.');
		}
		return $node ?? ($create ? $doc->documentElement->appendChild($doc->createElement($name)) : null);
	}

	private static function only(DOMDocument $doc, string $query): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query($query);
		if ($nodes->length > 1) {
			throw new InvalidArgumentException('Ambiguous API credential ownership.');
		}
		return $nodes->item(0);
	}

	private static function key(DOMDocument $doc, string $id): ?DOMElement {
		// Match any conflicting configured ID, including spelling variants of the same hexadecimal ID.
		return self::only($doc, '/freesense/restapi/apitoken[id[translate(., "ABCDEF", "abcdef")=' . DOMXPath::quote($id) . ']]');
	}

	private static function owner(DOMDocument $doc): ?DOMElement {
		return self::only($doc, '/freesense/system/user[name=' . DOMXPath::quote(self::OWNER) . ']');
	}

	private static function fields(DOMElement $entry): array {
		$fields = [];
		foreach (XmlFields::elements($entry) as $field) {
			$fields[$field->tagName][] = XmlFields::text($field);
		}
		if (isset($fields['priv'])) {
			sort($fields['priv'], SORT_STRING);
		}
		return $fields;
	}

	private static function matches(DOMElement $entry, array $expected): bool {
		$actual = self::fields($entry);
		ksort($actual, SORT_STRING);
		ksort($expected, SORT_STRING);
		return $actual === $expected;
	}

	private static function append(DOMElement $parent, string $name, array $fields): DOMElement {
		$doc = $parent->ownerDocument;
		$entry = $parent->appendChild($doc->createElement($name));
		foreach ($fields as $key => $values) {
			foreach ($values as $value) {
				$entry->appendChild($doc->createElement($key, $value));
			}
		}
		return $entry;
	}

	private static function tokenFields(string $id, string $hash, int $expires): array {
		return ['id' => [$id], 'managed' => [self::MARK], 'username' => [self::OWNER], 'hash' => [$hash],
			'expires' => [(string)$expires], 'scopes' => ['status:read'], 'readonly' => ['']];
	}

	public static function present(DOMDocument $doc, string $id, int $expires): bool {
		if (self::section($doc, 'system') === null || self::section($doc, 'restapi') === null
			|| self::only($doc, '/freesense/restapi/enable') === null) {
			return false;
		}
		$owner = self::owner($doc);
		$key = self::key($doc, $id);
		if ($owner === null || $key === null || !self::matches($owner, self::OWNER_FIELDS)) {
			return false;
		}
		$hash = XmlFields::optionalText($key, 'hash') ?? '';
		return preg_match('/\A[a-f0-9]{64}\z/', $hash) === 1 && self::matches($key, self::tokenFields($id, $hash, $expires));
	}

	public static function issue(DOMDocument $doc, string $id, string $hash, int $expires, bool $first): void {
		$path = new DOMXPath($doc);
		if (!preg_match('/\A[a-f0-9]{64}\z/', $hash) || self::key($doc, $id) !== null
			|| $path->query('/freesense/restapi/apitoken[hash=' . DOMXPath::quote($hash) . ']')->length) {
			throw new InvalidArgumentException('Use a new key ID and a SHA-256 verifier from the operator device.');
		}
		if ($first) {
			if (self::owner($doc) !== null || $path->query('/freesense/restapi/apitoken[username=' . DOMXPath::quote(self::OWNER) . ']')->length) {
				throw new InvalidArgumentException('The reserved LAN status identity or a credential referring to it already exists.');
			}
			self::append(self::section($doc, 'system', true), 'user', self::OWNER_FIELDS);
		}
		$api = self::section($doc, 'restapi', true);
		if (self::only($doc, '/freesense/restapi/enable') === null) {
			$api->appendChild($doc->createElement('enable'))->setAttribute('managed', self::MARK);
		}
		self::append($api, 'apitoken', self::tokenFields($id, $hash, $expires));
	}

	public static function retire(DOMDocument $doc, string $id, bool $last): void {
		$key = self::key($doc, $id);
		if ($key !== null && XmlFields::optionalText($key, 'managed') === self::MARK
			&& XmlFields::optionalText($key, 'username') === self::OWNER) {
			$key->remove();
		}
		if (!$last) {
			return;
		}
		$owner = self::owner($doc);
		$path = new DOMXPath($doc);
		if ($owner !== null && self::matches($owner, self::OWNER_FIELDS)
			&& !$path->query('/freesense/restapi/apitoken[username=' . DOMXPath::quote(self::OWNER) . ']')->length) {
			$owner->remove();
		}
		$enable = self::only($doc, '/freesense/restapi/enable');
		if ($enable !== null && $enable->getAttribute('managed') === self::MARK) {
			$enable->remove();
		}
	}
}
