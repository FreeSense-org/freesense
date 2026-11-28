<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

final class DomainOverrideCatalog {
	private static function id(array $row): string {
		return substr(hash('sha256', json_encode([$row['domain'], $row['address'], $row['port']], JSON_THROW_ON_ERROR)), 0, 32);
	}

	private static function entries(DOMDocument $doc): array {
		$section = ResolverSettings::section($doc);
		$entries = $zones = [];
		foreach ($section ? XmlFields::elements($section) : [] as $node) {
			if ($node->tagName !== 'domainoverrides') continue;
			$row = DomainForwarders::read($node);
			DomainForwarders::add($zones, $row);
			$entries[self::id($row)] = [$node, $row];
		}
		DomainForwarders::resolve($zones);
		return $entries;
	}

	private static function revision(array $entries): string {
		return hash('sha256', json_encode(array_column($entries, 1), JSON_THROW_ON_ERROR));
	}

	public static function snapshot(DOMDocument $doc): array {
		$entries = self::entries($doc);
		$tls = [];
		foreach ($entries as [, $row]) {
			$tls[$row['domain']] = ($tls[$row['domain']] ?? false) || $row['tls'];
		}
		$rows = [];
		foreach ($entries as $id => [, $row]) {
			$zoneTls = $tls[$row['domain']];
			$rows[] = ['id' => $id, 'zoneTls' => $zoneTls, 'effectivePort' => $row['port'] ?? ($zoneTls ? 853 : 53)] + $row;
		}
		return ['revision' => self::revision($entries), 'rows' => $rows];
	}

	/** Change one approved row under the configuration writer lock. */
	public static function change(DOMDocument $doc, string $revision, ?string $id, ?array $values, array $locals = []): array {
		$entries = self::entries($doc);
		if (!hash_equals(self::revision($entries), $revision) || ($id !== null && !isset($entries[$id]))) {
			throw new DomainException('Domain overrides have changed. Refresh before saving.');
		}
		$previous = $id === null ? null : $entries[$id][0];
		if ($values === null) {
			if ($previous === null) throw new DomainException('The selected domain override is unavailable.');
			self::validateChange($entries, $id, null);
			$previous->remove();
			unset($entries[$id]);
			return ['id' => $id, 'revision' => self::revision($entries)];
		}

		$element = $doc->createElement('domainoverrides');
		$endpoint = $values['address'] . (isset($values['port']) ? '@' . $values['port'] : '');
		foreach (['domain' => $values['domain'], 'ip' => $endpoint, 'descr' => $values['description'], 'tls_hostname' => $values['hostname'] ?? ''] as $key => $value) {
			$element->appendChild($doc->createElement($key))->textContent = $value;
		}
		if ($values['tls']) $element->appendChild($doc->createElement('forward_tls_upstream'));

		$row = DomainForwarders::read($element);
		if (in_array($row['address'], $locals, true)) {
			throw new InvalidField('address', 'A domain forwarder must be a separate host.');
		}
		self::validateChange($entries, $id, $row);
		if ($previous === null) {
			$section = ResolverSettings::section($doc) ?? $doc->documentElement->appendChild($doc->createElement('unbound'));
			$section->appendChild($element);
		} elseif ($entries[$id][1] !== $row) {
			$previous->replaceWith($element);
		}
		$next = self::snapshot($doc);
		return ['id' => self::id($row), 'revision' => $next['revision']];
	}

	private static function validateChange(array $entries, ?string $id, ?array $row): void {
		$zones = [];
		try {
			foreach ($entries as $key => [, $other]) {
				$candidate = $key === $id ? $row : $other;
				if ($candidate !== null) DomainForwarders::add($zones, $candidate);
			}
			if ($id === null && $row !== null) DomainForwarders::add($zones, $row);
			DomainForwarders::resolve($zones);
		} catch (InvalidArgumentException $error) {
			throw new InvalidField('address', $error->getMessage());
		}
	}
}
