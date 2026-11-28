<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMElement;
use FreeSense\Config\XmlFields;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Preserve primary-name order for canonical reverse records, including mixed-family overrides. */
final class HostOverrides {
	public const int MAX_NAMES = 128;
	public const int MAX_ADDRESSES = 64;

	public static function append(array &$hosts, DOMElement $row): void {
		self::index($hosts, self::read($row));
	}

	public static function read(DOMElement $row): array {
		$fields = self::fields($row, ['host', 'domain', 'ip', 'descr', 'aliases']);
		$aliases = [];
		if (isset($fields['aliases'])) {
			foreach (XmlFields::elements($fields['aliases']) as $alias) {
				if ($alias->tagName !== 'item') {
					throw new InvalidArgumentException('Expected a DNS alias entry.');
				}
				if (count($aliases) >= self::MAX_NAMES - 1) {
					throw new InvalidField('aliases', 'Expected up to 128 DNS names across hosts and aliases.');
				}
				$aliasFields = self::fields($alias, ['host', 'domain', 'description']);
				$aliases[] = self::identity($aliasFields, 'description');
			}
		}
		$members = explode(',', $fields['ip'] ?? '', self::MAX_ADDRESSES + 1);
		if (count($members) > self::MAX_ADDRESSES) {
			throw new InvalidField('addresses', 'Expected up to 64 addresses per DNS override.');
		}
		$addresses = [];
		foreach ($members as $member) {
			$ip = IpLiteral::parse(trim($member));
			if ($ip === null || $ip->prefix !== null) {
				throw new InvalidField('addresses', 'Expected an IPv4 or IPv6 host address in the DNS override.');
			}
			$addresses[$ip->selector()] = true;
		}
		return self::identity($fields, 'descr') + ['addresses' => array_keys($addresses), 'aliases' => $aliases];
	}

	private static function identity(array $fields, string $description): array {
		return ['host' => $fields['host'] ?? '', 'domain' => $fields['domain'] ?? '', 'description' => $fields[$description] ?? ''];
	}

	public static function index(array &$hosts, array $record): void {
		if (count($hosts) + count($record['aliases']) + 1 > self::MAX_NAMES) {
			throw new InvalidField('aliases', 'Expected up to 128 DNS names across hosts and aliases.');
		}
		foreach ([$record, ...$record['aliases']] as $i => $entry) {
			$name = self::name($entry);
			if (isset($hosts[$name])) {
				throw new InvalidField($i ? 'aliases' : 'domain', 'Each configured DNS name must be distinct.');
			}
			$hosts[$name] = $record['addresses'];
		}
	}

	private static function fields(DOMElement $row, array $allowed): array {
		$fields = [];
		foreach (XmlFields::elements($row) as $node) {
			$key = $node->tagName;
			if (!in_array($key, $allowed, true) || isset($fields[$key])) {
				throw new InvalidArgumentException('Unexpected or repeated DNS override field.');
			}
			$fields[$key] = $key === 'aliases' ? $node : XmlFields::text($node);
		}
		return $fields;
	}

	public static function name(array $fields): string {
		$host = $fields['host'] ?? '';
		$domain = $fields['domain'] ?? '';
		$name = strtolower($host === '' ? $domain : "$host.$domain");
		if ($domain === '' || str_contains($host, '.') || !TextFormat::DnsDomain->accepts($name)) {
			throw new InvalidArgumentException('Expected a valid DNS domain and optional host label.');
		}
		return $name;
	}
}
