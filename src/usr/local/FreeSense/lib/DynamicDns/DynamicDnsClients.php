<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\Config\RecordList;
use FreeSense\Validation\InvalidField;

/** The saved Dynamic DNS clients (`dyndnses/dyndns`) with the 1.2 element names, value forms and form checks. */
final class DynamicDnsClients {
	public const array CHECK_IP_MODES = ['default' => 'Automatic (default)', 'always' => 'Always use the Check IP service',
		'never' => 'Never use the Check IP service'];
	public const array FLAGS = ['wildcard', 'proxied', 'verboselog', 'curl_ipresolve_v4', 'curl_ssl_verifypeer', 'curl_proxy'];

	public static function list(): RecordList {
		return new RecordList('dyndnses', 'dyndns', 128);
	}

	/** @return list<DynamicDnsClient> */
	public static function all(DOMDocument $document): array {
		$clients = [];
		foreach (self::list()->rows($document) as $index => $fields) {
			$clients[] = new DynamicDnsClient($index, $fields);
		}
		return $clients;
	}

	public static function find(DOMDocument $document, int $index): DynamicDnsClient {
		return self::all($document)[$index] ?? throw new DomainException('The Dynamic DNS client no longer exists.');
	}

	/**
	 * Add (`$index` null) or change a client. `$copyFrom` supplies the password of a duplicated client.
	 * @param array<string,mixed> $v the form values, `disable` is the 1.2 "Disable this client" box
	 * @return int the saved client's position
	 */
	public static function save(DOMDocument $document, string $revision, ?int $index, ?int $copyFrom, array $v): int {
		RecordRules::requireRevision(self::list(), $document, $revision);
		$old = $index === null ? null : self::find($document, $index);
		$source = $old ?? ($copyFrom === null ? null : self::find($document, $copyFrom));
		$type = (string)$v['type'];
		if (!ProviderCatalog::known($type)) throw new InvalidField('type', 'The specified Service Type is invalid.');
		$custom = ProviderCatalog::custom($type);
		$interfaces = RecordRules::interfaces($document);
		$interface = (string)$v['interface'];
		if (!isset($interfaces[$interface])) throw new InvalidField('interface', 'A valid interface to monitor must be selected.');
		$requestif = $custom ? (string)$v['requestif'] : $interface;
		if (!isset($interfaces[$requestif])) throw new InvalidField('requestif', 'A valid interface to send the update from must be selected.');
		$mode = (string)$v['check_ip_mode'];
		if (!isset(self::CHECK_IP_MODES[$mode])) throw new InvalidField('check_ip_mode', 'The specified option for Check IP Mode is invalid.');

		$host = trim(RecordRules::line((string)$v['host'], 'host', 253));
		$domain = trim(RecordRules::line((string)$v['domainname'], 'domainname', 253));
		$username = RecordRules::line((string)$v['username'], 'username', 512);
		$saved = $source?->password() ?? null;
		// A saved password belongs to its service: changing the service type asks for it again.
		if ($source !== null && $source->type() !== $type) $saved = null;
		$password = RecordRules::secret((string)$v['passwordfld'], (string)$v['passwordfld_confirm'], $saved) ?? '';

		if (!$custom) {
			if ($type !== 'dnsomatic' && $host === '') throw new InvalidField('host', 'The Hostname field is required.');
			if ($password === '') throw new InvalidField('passwordfld', 'The Password field is required.');
			if (ProviderCatalog::needsUsername($type)) {
				if ($username === '') throw new InvalidField('username', 'The Username field is required.');
				if (preg_match('/[^a-z0-9\-\+.@_:#]/i', $username) === 1) throw new InvalidField('username', 'The username contains invalid characters.');
			}
			if (ProviderCatalog::splitDomain($type) && $domain === '') throw new InvalidField('domainname', 'The Domain name field is required.');
			if ($domain !== '' && !RecordRules::domain($domain)) throw new InvalidField('domainname', 'The domain name contains invalid characters.');
			if ($host !== '') self::requireHost($type, $host, $domain);
		}
		$url = trim(RecordRules::line((string)$v['updateurl'], 'updateurl', 4096));
		if ($custom && $url === '') throw new InvalidField('updateurl', 'The Update URL field is required.');
		if ($url !== '' && !RecordRules::url($url)) throw new InvalidField('updateurl', 'The Update URL must start with http:// or https://.');
		$mx = trim((string)$v['mx']);
		if ($mx !== '' && !RecordRules::domain($mx)) throw new InvalidField('mx', 'The MX contains invalid characters.');
		$ttl = trim((string)$v['ttl']);
		if ($ttl !== '' && preg_match('/\A[0-9]{1,10}\z/', $ttl) !== 1) throw new InvalidField('ttl', 'TTL must be a number.');
		$age = trim((string)$v['maxcacheage']);
		if ($age !== '' && (preg_match('/\A[0-9]{1,5}\z/', $age) !== 1 || (int)$age < 1)) {
			throw new InvalidField('maxcacheage', 'The max cache age must be an integer and greater than 0 (or empty for the default).');
		}
		$zone = trim(RecordRules::line((string)$v['zoneid'], 'zoneid', 512));
		$match = trim((string)$v['resultmatch'], "\t\n\r");
		if (strlen($match) > 4096 || str_contains($match, "\0")) throw new InvalidField('resultmatch', 'The Result Match is too long.');
		$descr = RecordRules::line((string)$v['descr'], 'descr');

		$list = self::list();
		$record = $index === null ? $list->append($document) : $list->elements($document)[$index];
		$stf = static fn(string $role): string => str_ends_with($type, '-v6') && self::tunnelled($document, $role) ? $role . '_stf' : $role;
		$values = [
			'check_ip_mode' => $mode === 'default' ? null : $mode,
			'type' => $type,
			'username' => $username,
			'password' => base64_encode($password),
			'host' => ($type === 'name.com' || $type === 'name.com-v6') && $host === '@' ? '' : $host,
			'domainname' => $domain,
			'mx' => $mx,
			// As 1.2: the stored "enable" flag is the opposite of the "Disable" box.
			'enable' => $v['disable'] !== true,
			'interface' => $stf($interface),
			'zoneid' => $zone,
			'ttl' => $ttl,
			'maxcacheage' => $age,
			'updateurl' => $url,
			'resultmatch' => $match,
			'requestif' => $custom ? ($v['curl_ipresolve_v4'] === true ? $requestif : $stf($requestif)) : $stf($interface),
			'descr' => $descr,
		];
		foreach (self::FLAGS as $flag) {
			// "Use Proxy" is only offered when a proxy is configured: keep the saved choice otherwise.
			if (array_key_exists($flag, $v)) $values[$flag] = $v[$flag] === true;
		}
		RecordList::write($record, $values);
		self::number($document);
		return $index ?? count($list->elements($document)) - 1;
	}

	public static function remove(DOMDocument $document, string $revision, int $index): DynamicDnsClient {
		RecordRules::requireRevision(self::list(), $document, $revision);
		$client = self::find($document, $index);
		self::list()->remove($document, $index);
		self::number($document);
		return $client;
	}

	/** @return bool whether the client is enabled now */
	public static function toggle(DOMDocument $document, string $revision, int $index): bool {
		RecordRules::requireRevision(self::list(), $document, $revision);
		$enabled = !self::find($document, $index)->enabled();
		RecordList::write(self::list()->elements($document)[$index], ['enable' => $enabled]);
		return $enabled;
	}

	/** 1.2 keeps each client's position in `id`. */
	private static function number(DOMDocument $document): void {
		foreach (self::list()->elements($document) as $index => $record) {
			RecordList::write($record, ['id' => (string)$index]);
		}
	}

	private static function requireHost(string $type, string $host, string $domain): void {
		$apex = ProviderCatalog::apexHost($type) && ($host === '@' || $host === '@.');
		$star = ProviderCatalog::wildcardHost($type) && ($host === '*' || $host === '*.');
		$wildcard = false;
		if ($apex || $star) {
			$name = $domain;
		} elseif (preg_match('/\A(?:azure|azurev6|cloudflare(?:-v6)?|gandi-livedns(?:-v6)?|hover|linode(?:-v6)?|name\.com(?:-v6)?|noip|porkbun(?:-v6)?|yandex(?:-v6)?)\z/', $type) === 1) {
			$name = $host === '@' ? $domain : "$host.$domain";
			$name = rtrim($name, '.');
			$wildcard = true;
		} else {
			$name = $host;
			$wildcard = str_starts_with($type, 'route53');
		}
		// DNS Made Easy, GleSYS and the HE tunnel broker take a numeric record or tunnel ID here, which also passes.
		if (!RecordRules::domain($name, $wildcard)) throw new InvalidField('host', 'The hostname contains invalid characters.');
	}

	private static function tunnelled(DOMDocument $document, string $role): bool {
		$path = new \DOMXPath($document);
		return preg_match('/\A[a-z0-9]+\z/', $role) === 1
			&& in_array(trim($path->evaluate("string(/freesense/interfaces/$role/ipaddrv6)")), ['6rd', '6to4'], true);
	}
}
