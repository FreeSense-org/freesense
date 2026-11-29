<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\Validation\InvalidField;

/**
 * The `captiveportal/<zone>` and `voucher/<zone>` sections in the 1.2 form: the zone name is the element name, a true option
 * is an empty element, a false one is absent, and records are repeated elements. Unknown children are kept.
 */
final class PortalConfig {
	public const int MAX_ZONES = 32;
	/** The element order the 1.2 configuration page writes. */
	private const array ORDER = ['zoneid', 'interface', 'descr', 'maxproc', 'maxprocperip', 'timeout', 'idletimeout', 'trafficquota',
		'freelogins_count', 'freelogins_resettimeout', 'freelogins_updatetimeouts', 'enable', 'auth_method', 'auth_server', 'auth_server2',
		'radacct_server', 'localauth_priv', 'radacct_enable', 'reauthenticate', 'preservedb', 'radmac_secret', 'radmac_fallback',
		'reauthenticateacct', 'httpslogin', 'httpsname', 'preauthurl', 'blockedmacsurl', 'peruserbw', 'bwdefaultdn', 'bwdefaultup',
		'certref', 'nohttpsforwards', 'logoutwin_enable', 'nomacfilter', 'noconcurrentlogins', 'redirurl', 'radiussession_timeout',
		'radiustraffic_quota', 'radiusperuserbw', 'passthrumacadd', 'radmac_format', 'reverseacct', 'includeidletime', 'radiusnasid',
		'customhtml', 'customlogo', 'custombg', 'termsconditions', 'page', 'element', 'passthrumac', 'allowedip', 'allowedhostname',
		'enablebackwardsync', 'backwardsyncip', 'backwardsyncuser', 'backwardsyncpassword'];
	/** Names that are list elements in a 1.2 configuration file, so a zone cannot take them. */
	private const array RESERVED = ['acl', 'alias', 'aliasurl', 'allowedip', 'allowedhostname', 'authserver', 'bridged', 'ca', 'cert', 'crl',
		'config', 'columnitem', 'depends_on_package', 'disk', 'dnsserver', 'domainoverrides', 'element', 'field', 'fieldname', 'gateway_item',
		'gateway_group', 'gif', 'gre', 'group', 'hosts', 'ifgroupentry', 'igmpentry', 'item', 'key', 'lagg', 'member', 'menu', 'mobilekey',
		'monitor_type', 'mount', 'onetoone', 'option', 'package', 'passthrumac', 'phase1', 'phase2', 'ppp', 'pppoe', 'priv', 'proxyarpnet',
		'queue', 'pages', 'pipe', 'roll', 'route', 'row', 'rowhelperfield', 'rule', 'schedule', 'service', 'servernat', 'servers',
		'serversdisabled', 'shellcmd', 'staticmap', 'subqueue', 'timerange', 'tunnel', 'user', 'vip', 'virtual_server', 'vlan',
		'winsserver', 'wolentry', 'widget', 'qinqentry', 'voucher'];

	public static function validName(string $name): bool {
		return preg_match('/\A[a-z_][a-z0-9_]{1,31}\z/D', $name) === 1 && !str_starts_with($name, 'xml') && !in_array($name, self::RESERVED, true);
	}

	/** @return array<string,DOMElement> zone name => element, in configuration order */
	public static function zones(DOMDocument $doc, string $section = 'captiveportal'): array {
		$zones = [];
		foreach ($doc->documentElement?->childNodes ?? [] as $node) {
			if (!$node instanceof DOMElement || $node->tagName !== $section) continue;
			foreach ($node->childNodes as $zone) {
				if ($zone instanceof DOMElement && preg_match('/\A[A-Za-z_][A-Za-z0-9_]{0,31}\z/D', $zone->tagName) === 1) $zones[$zone->tagName] ??= $zone;
			}
		}
		return $zones;
	}

	public static function zone(DOMDocument $doc, string $name): DOMElement {
		return self::zones($doc)[$name] ?? throw new DomainException('The captive portal zone no longer exists.');
	}

	public static function voucher(DOMDocument $doc, string $name): ?DOMElement {
		return self::zones($doc, 'voucher')[$name] ?? null;
	}

	public static function has(?DOMElement $parent, string $name): bool {
		return self::child($parent, $name) !== null;
	}

	public static function text(?DOMElement $parent, string $name, string $default = ''): string {
		return self::child($parent, $name)?->textContent ?? $default;
	}

	public static function child(?DOMElement $parent, string $name): ?DOMElement {
		foreach ($parent?->childNodes ?? [] as $node) {
			if ($node instanceof DOMElement && $node->tagName === $name) return $node;
		}
		return null;
	}

	/** Write one value in place (or at its 1.2 position); null removes it. */
	public static function set(DOMElement $parent, string $name, ?string $value): void {
		$node = self::child($parent, $name);
		if ($value === null) {
			if ($node !== null) $parent->removeChild($node);
			return;
		}
		if ($node === null) {
			$node = $parent->ownerDocument->createElement($name);
			$parent->insertBefore($node, self::successor($parent, $name));
		}
		$node->textContent = $value;
	}

	public static function flag(DOMElement $parent, string $name, bool $on): void {
		self::set($parent, $name, $on ? '' : null);
	}

	private static function successor(DOMElement $parent, string $name): ?DOMElement {
		$rank = array_search($name, self::ORDER, true);
		if ($rank === false) return null;
		foreach ($parent->childNodes as $node) {
			if (!$node instanceof DOMElement) continue;
			$other = array_search($node->tagName, self::ORDER, true);
			if ($other !== false && $other > $rank) return $node;
		}
		return null;
	}

	/** @return list<array<string,string>> the scalar members of each repeated record */
	public static function records(?DOMElement $parent, string $tag): array {
		$records = [];
		foreach ($parent?->childNodes ?? [] as $node) {
			if (!$node instanceof DOMElement || $node->tagName !== $tag) continue;
			$record = [];
			foreach ($node->childNodes as $member) {
				if ($member instanceof DOMElement) $record[$member->tagName] = $member->textContent;
			}
			$records[] = $record;
		}
		return $records;
	}

	/** @param list<array<string,string>> $records */
	public static function replaceRecords(DOMElement $parent, string $tag, array $records): void {
		foreach (iterator_to_array($parent->childNodes) as $node) {
			if ($node instanceof DOMElement && $node->tagName === $tag) $parent->removeChild($node);
		}
		$before = self::successor($parent, $tag);
		foreach ($records as $record) {
			$element = $parent->insertBefore($parent->ownerDocument->createElement($tag), $before);
			foreach ($record as $key => $value) {
				$element->appendChild($parent->ownerDocument->createElement($key))->textContent = (string)$value;
			}
		}
	}

	public static function section(DOMDocument $doc, string $name): DOMElement {
		foreach ($doc->documentElement->childNodes as $node) {
			if ($node instanceof DOMElement && $node->tagName === $name) return $node;
		}
		return $doc->documentElement->appendChild($doc->createElement($name));
	}

	/** The 1.2 "Add Captive Portal Zone" page: a description and the privilege check on; the portal stays disabled. */
	public static function create(DOMDocument $doc, string $name, string $descr): string {
		$name = strtolower(trim($name));
		if (preg_match('/[^a-z0-9_]/', $name) === 1) throw new InvalidField('zone', 'The zone name can only contain letters, digits, and underscores ( _ ).');
		if (!self::validName($name)) throw new InvalidField('zone', 'Choose a zone name of 2 to 32 characters that does not start with a digit and is not reserved.');
		$zones = self::zones($doc);
		if (array_any(array_keys($zones), static fn(string $other): bool => strtolower($other) === $name)) {
			throw new InvalidField('zone', "Zone [$name] already exists.");
		}
		if (count($zones) >= self::MAX_ZONES) throw new InvalidField('zone', 'At most ' . self::MAX_ZONES . ' zones are supported.');
		$zone = self::section($doc, 'captiveportal')->appendChild($doc->createElement($name));
		self::set($zone, 'zoneid', (string)self::nextZoneId($doc));
		self::set($zone, 'descr', $descr);
		self::flag($zone, 'localauth_priv', true);
		return $name;
	}

	/** Remove the zone and its vouchers (1.2 services_captiveportal_zones.php). */
	public static function remove(DOMDocument $doc, string $name): void {
		$zone = self::zone($doc, $name);
		$voucher = self::voucher($doc, $name);
		$zone->parentNode->removeChild($zone);
		$voucher?->parentNode->removeChild($voucher);
	}

	/** The highest zone id in use plus two (listeners use 8000+id and, with HTTPS, 8001+id). */
	public static function nextZoneId(DOMDocument $doc): int {
		$ids = array_map(static fn(DOMElement $zone): int => (int)self::text($zone, 'zoneid'), array_values(self::zones($doc)));
		return max([0, ...$ids]) + 2;
	}

	public static function revision(DOMDocument $doc, ?string $name = null): string {
		$parts = [];
		foreach (['captiveportal', 'voucher'] as $section) {
			foreach (self::zones($doc, $section) as $zone => $element) {
				if ($name === null || $zone === $name) $parts[] = $section . "\0" . $doc->saveXML($element);
			}
		}
		return hash('sha256', "freesense-portal-v1\0" . implode("\0", $parts));
	}
}
