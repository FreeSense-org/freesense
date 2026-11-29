<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use DOMDocument;
use DomainException;
use FreeSense\Config\RecordList;
use FreeSense\Dns\ResolverInterfaces;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** The saved RFC 2136 clients (`dnsupdates/dnsupdate`). The TSIG key is stored as 1.2 did and never sent to a browser. */
final class Rfc2136Clients {
	public const array ALGORITHMS = ['hmac-md5' => 'HMAC-MD5 (legacy default)', 'hmac-sha1' => 'HMAC-SHA1',
		'hmac-sha224' => 'HMAC-SHA224', 'hmac-sha256' => 'HMAC-SHA256 (current bind9 default)', 'hmac-sha384' => 'HMAC-SHA384',
		'hmac-sha512' => 'HMAC-SHA512 (most secure)'];
	public const array SOURCE_FAMILIES = ['' => 'Default', 'inet' => 'IPv4', 'inet6' => 'IPv6'];
	public const array RECORD_TYPES = ['A' => 'A (IPv4)', 'AAAA' => 'AAAA (IPv6)', 'both' => 'Both'];

	public static function list(): RecordList {
		return new RecordList('dnsupdates', 'dnsupdate', 128);
	}

	/** @return list<Rfc2136Client> */
	public static function all(DOMDocument $document): array {
		$clients = [];
		foreach (self::list()->rows($document) as $index => $fields) {
			$clients[] = new Rfc2136Client($index, $fields);
		}
		return $clients;
	}

	public static function find(DOMDocument $document, int $index): Rfc2136Client {
		return self::all($document)[$index] ?? throw new DomainException('The RFC 2136 client no longer exists.');
	}

	/** @return array<string,string> the "Update Source" list: the interface default, none, then the local addresses */
	public static function updateSources(DOMDocument $document): array {
		$choices = ['' => 'Default (use Interface above)', 'none' => 'Do not specify'];
		foreach (ResolverInterfaces::choices($document) as $key => $label) {
			if ($key !== ResolverInterfaces::ALL) $choices[$key] = $label;
		}
		return $choices;
	}

	/** @param array<string,mixed> $v */
	public static function save(DOMDocument $document, string $revision, ?int $index, ?int $copyFrom, array $v): int {
		RecordRules::requireRevision(self::list(), $document, $revision);
		$old = $index === null ? null : self::find($document, $index);
		$source = $old ?? ($copyFrom === null ? null : self::find($document, $copyFrom));
		$host = trim((string)$v['host']);
		if ($host === '') throw new InvalidField('host', 'The Hostname field is required.');
		if (!RecordRules::domain($host)) throw new InvalidField('host', 'The DNS update host name contains invalid characters.');
		$zone = trim((string)$v['zone']);
		if ($zone !== '' && !RecordRules::domain($zone)) throw new InvalidField('zone', 'The DNS zone name contains invalid characters.');
		$ttl = trim((string)$v['ttl']);
		if (preg_match('/\A[0-9]{1,10}\z/', $ttl) !== 1 || (int)$ttl < 1) throw new InvalidField('ttl', 'The DNS update TTL must be an integer.');
		$keyname = trim((string)$v['keyname']);
		if (!RecordRules::domain($keyname)) throw new InvalidField('keyname', 'The DNS update key name contains invalid characters.');
		$algorithm = (string)$v['keyalgorithm'];
		if (!isset(self::ALGORITHMS[$algorithm])) throw new InvalidField('keyalgorithm', 'The DNS update key algorithm is invalid.');
		$key = (string)$v['keydata'] !== '' ? trim((string)$v['keydata']) : ($source?->text('keydata') ?? '');
		if ($key === '') throw new InvalidField('keydata', 'The Key field is required.');
		// The key is written into the nsupdate key file inside quotes.
		if (strlen($key) > 1024 || preg_match('/["\\\\\r\n\x00]/', $key) === 1) {
			throw new InvalidField('keydata', 'The DNS update key contains an invalid character (quote, backslash or line break).');
		}
		$server = trim((string)$v['server']);
		if ($server !== '' && !self::validServer($server)) {
			throw new InvalidField('server', 'Enter an IP address or host name, optionally followed by a space and a port.');
		}
		$interface = (string)$v['interface'];
		if (!isset(RecordRules::interfaces($document)[$interface])) throw new InvalidField('interface', 'A valid interface must be selected.');
		$updatesource = (string)$v['updatesource'];
		if (!isset(self::updateSources($document)[$updatesource])) throw new InvalidField('updatesource', 'A valid update source must be selected.');
		$family = (string)$v['updatesourcefamily'];
		if (!isset(self::SOURCE_FAMILIES[$family])) throw new InvalidField('updatesourcefamily', 'A valid update source family must be selected.');
		$type = (string)$v['recordtype'];
		if (!isset(self::RECORD_TYPES[$type])) throw new InvalidField('recordtype', 'A valid record type must be selected.');

		$list = self::list();
		$record = $index === null ? $list->append($document) : $list->elements($document)[$index];
		RecordList::write($record, ['enable' => $v['enable'] === true, 'host' => $host, 'zone' => $zone, 'ttl' => $ttl, 'keyname' => $keyname,
			'keyalgorithm' => $algorithm, 'keydata' => $key, 'server' => $server, 'usetcp' => $v['usetcp'] === true,
			'usepublicip' => $v['usepublicip'] === true, 'recordtype' => $type, 'interface' => $interface, 'updatesource' => $updatesource,
			'updatesourcefamily' => $family, 'descr' => RecordRules::line((string)$v['descr'], 'descr')]);
		return $index ?? count($list->elements($document)) - 1;
	}

	public static function validServer(string $server): bool {
		if (preg_match('/\A(\S+)(?: ([0-9]{1,5}))?\z/', $server, $match) !== 1) return false;
		if (isset($match[2]) && ((int)$match[2] < 1 || (int)$match[2] > 65535)) return false;
		return filter_var($match[1], FILTER_VALIDATE_IP) !== false || TextFormat::Hostname->accepts($match[1]);
	}

	public static function remove(DOMDocument $document, string $revision, int $index): Rfc2136Client {
		RecordRules::requireRevision(self::list(), $document, $revision);
		$client = self::find($document, $index);
		self::list()->remove($document, $index);
		return $client;
	}

	public static function toggle(DOMDocument $document, string $revision, int $index): bool {
		RecordRules::requireRevision(self::list(), $document, $revision);
		$enabled = !self::find($document, $index)->enabled();
		RecordList::write(self::list()->elements($document)[$index], ['enable' => $enabled]);
		return $enabled;
	}
}
