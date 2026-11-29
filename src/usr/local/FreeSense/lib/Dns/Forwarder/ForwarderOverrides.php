<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns\Forwarder;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\Config\RecordList;
use FreeSense\Network\LocalAddresses;
use FreeSense\Validation\InvalidField;

/** Host overrides (`dnsmasq/hosts`, with `aliases/item`) and domain overrides (`dnsmasq/domainoverrides`). */
final class ForwarderOverrides {
	public const int MAX_ALIASES = 32;

	private static function hostList(): RecordList {
		return new RecordList('dnsmasq', 'hosts', 512);
	}

	private static function domainList(): RecordList {
		return new RecordList('dnsmasq', 'domainoverrides', 512);
	}

	/** @return list<array{index:int,host:string,domain:string,ip:string,descr:string,aliases:list<array{host:string,domain:string,description:string}>}> */
	public static function hosts(DOMDocument $document): array {
		$rows = [];
		foreach (self::hostList()->elements($document) as $index => $element) {
			$fields = RecordList::fields($element);
			$aliases = [];
			foreach ($element->getElementsByTagName('item') as $item) {
				$alias = RecordList::fields($item);
				if (($alias['host'] ?? '') === '' && ($alias['domain'] ?? '') === '') continue;
				$aliases[] = ['host' => $alias['host'] ?? '', 'domain' => $alias['domain'] ?? '', 'description' => $alias['description'] ?? ''];
			}
			$rows[] = ['index' => $index, 'host' => $fields['host'] ?? '', 'domain' => $fields['domain'] ?? '', 'ip' => $fields['ip'] ?? '',
				'descr' => $fields['descr'] ?? '', 'aliases' => $aliases];
		}
		return $rows;
	}

	/** @return list<array{index:int,domain:string,ip:string,source:string,descr:string}> */
	public static function domains(DOMDocument $document): array {
		$rows = [];
		foreach (self::domainList()->rows($document) as $index => $fields) {
			[$ip, $source] = array_pad(explode('@', $fields['ip'] ?? '', 2), 2, '');
			$rows[] = ['index' => $index, 'domain' => $fields['domain'] ?? '', 'ip' => $ip, 'source' => $source, 'descr' => $fields['descr'] ?? ''];
		}
		return $rows;
	}

	private static function requireRevision(DOMDocument $document, string $revision): void {
		if (!hash_equals(ForwarderSettings::revision($document), $revision)) {
			throw new DomainException('The saved DNS Forwarder settings changed. Refresh before saving.');
		}
	}

	/** A single host label. */
	private static function hostName(string $text): bool {
		return preg_match('/\A[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\z/i', $text) === 1;
	}

	public static function domainName(string $text): bool {
		$text = str_ends_with($text, '.') ? substr($text, 0, -1) : $text;
		return $text !== '' && strlen($text) <= 253
			&& preg_match('/\A(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\z/i', $text) === 1;
	}

	private static function description(string $text, string $field): string {
		if (strlen($text) > 255 || preg_match('//u', $text) !== 1 || preg_match('/[\x00-\x1f\x7f]/', $text) === 1) {
			throw new InvalidField($field, 'Enter one line of up to 255 characters.');
		}
		return $text;
	}

	/** @param array<string,mixed> $v host, domain, ip, descr and aliases records */
	public static function saveHost(DOMDocument $document, string $revision, ?int $index, array $v): void {
		self::requireRevision($document, $revision);
		$host = trim((string)$v['host']);
		if ($host !== '' && !self::hostName($host)) {
			throw new InvalidField('host', "The hostname can only contain the characters A-Z, 0-9 and '-'. Omit the domain part.");
		}
		$domain = trim((string)$v['domain']);
		if (!self::domainName($domain)) throw new InvalidField('domain', 'A valid domain must be specified.');
		$ip = trim((string)$v['ip']);
		if (filter_var($ip, FILTER_VALIDATE_IP) === false) throw new InvalidField('ip', 'A valid IP address must be specified.');
		$aliases = [];
		if (count($v['aliases']) > self::MAX_ALIASES) throw new InvalidField('aliases', 'Too many additional names.');
		foreach ($v['aliases'] as $alias) {
			$name = trim((string)($alias['host'] ?? ''));
			$zone = trim((string)($alias['domain'] ?? ''));
			$note = (string)($alias['description'] ?? '');
			if ($name === '' && $zone === '' && $note === '') continue;
			if ($name !== '' && !self::hostName($name)) throw new InvalidField('aliases', 'Hostnames in an alias list can only contain A-Z, 0-9 and "-".');
			if (!self::domainName($zone)) throw new InvalidField('aliases', 'A valid domain must be specified in alias list.');
			$aliases[] = ['host' => $name, 'domain' => $zone, 'description' => self::description($note, 'aliases')];
		}
		$family = str_contains($ip, ':');
		foreach (self::hosts($document) as $row) {
			if ($row['index'] !== $index && strcasecmp($row['host'], $host) === 0 && strcasecmp($row['domain'], $domain) === 0
				&& str_contains($row['ip'], ':') === $family) {
				throw new InvalidField('host', 'This host/domain override combination already exists with an ' . ($family ? 'IPv6' : 'IPv4') . ' address.');
			}
		}
		$list = self::hostList();
		$record = $index === null ? $list->append($document)
			: ($list->elements($document)[$index] ?? throw new DomainException('The host override no longer exists.'));
		RecordList::write($record, ['host' => $host, 'domain' => $domain, 'ip' => $ip,
			'descr' => self::description((string)$v['descr'], 'descr'), 'aliases' => '']);
		$container = array_find(iterator_to_array($record->childNodes), static fn($node): bool => $node instanceof DOMElement && $node->tagName === 'aliases');
		foreach ($aliases as $alias) {
			RecordList::write($container->appendChild($document->createElement('item')), $alias);
		}
	}

	/** @param array<string,mixed> $v domain, ip, source, descr @param ?list<string> $local the firewall's addresses */
	public static function saveDomain(DOMDocument $document, string $revision, ?int $index, array $v, ?array $local = null): void {
		self::requireRevision($document, $revision);
		$domain = trim((string)$v['domain']);
		if ($domain === '_msdcs' || str_starts_with($domain, '_msdcs.')) {
			$rest = substr($domain, 7);
			if ($rest !== '' && !self::domainName($rest)) throw new InvalidField('domain', 'A valid domain must be specified after _msdcs.');
		} elseif (!self::domainName($domain)) {
			throw new InvalidField('domain', 'A valid domain must be specified.');
		}
		$ip = trim((string)$v['ip']);
		if (!self::server($ip)) {
			throw new InvalidField('ip', 'A valid IP address must be specified, or # for an exclusion or ! to not forward at all.');
		}
		$source = trim((string)$v['source']);
		$old = $index === null ? null : (self::domains($document)[$index] ?? throw new DomainException('The domain override no longer exists.'));
		if ($source !== '') {
			if ($ip === '#' || $ip === '!') {
				throw new InvalidField('source', 'A source IP address can only be used with a DNS server IP address, not with # or !.');
			}
			if (filter_var($source, FILTER_VALIDATE_IP) === false
				|| ($source !== ($old['source'] ?? null) && !in_array(inet_ntop(inet_pton($source)), $local ?? LocalAddresses::observed(), true))) {
				throw new InvalidField('source', 'An interface IP address must be specified for the DNS query source.');
			}
		}
		$list = self::domainList();
		$record = $index === null ? $list->append($document) : $list->elements($document)[$index];
		RecordList::write($record, ['domain' => $domain, 'ip' => $source === '' ? $ip : "$ip@$source",
			'descr' => self::description((string)$v['descr'], 'descr')]);
	}

	/** "#", "!", an address, or an address with a "#port" (dnsmasq server syntax). */
	public static function server(string $text): bool {
		if ($text === '#' || $text === '!') return true;
		[$address, $port] = array_pad(explode('#', $text, 2), 2, null);
		return filter_var($address, FILTER_VALIDATE_IP) !== false
			&& ($port === null || (preg_match('/\A[1-9][0-9]{0,4}\z/', $port) === 1 && (int)$port <= 65535));
	}

	public static function removeHost(DOMDocument $document, string $revision, int $index): void {
		self::requireRevision($document, $revision);
		self::hostList()->remove($document, $index);
	}

	public static function removeDomain(DOMDocument $document, string $revision, int $index): void {
		self::requireRevision($document, $revision);
		self::domainList()->remove($document, $index);
	}
}
