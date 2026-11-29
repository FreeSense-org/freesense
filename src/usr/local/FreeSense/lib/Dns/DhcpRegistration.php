<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Compile early registrations exclusively from explicitly configured DHCP reservations. */
final class DhcpRegistration {
	public const array POLICIES = ['default', 'enable', 'disable'];
	public const string FALLBACK_DOMAIN = 'unknown.home.arpa';

	public static function policy(string $value): string {
		if (!in_array($value, self::POLICIES, true)) { throw new InvalidField('registrationPolicy', 'Choose the inherited, enabled or disabled registration policy.'); }
		return $value;
	}

	public static function domain(string $value): string {
		if (!TextFormat::DnsDomain->accepts($value)) { throw new InvalidField('registrationDomain', 'Enter the local DNS domain without a trailing dot.'); }
		return strtolower($value);
	}

	private static function systemDomain(DOMDocument $doc): string {
		$system = (new DOMXPath($doc))->query('/freesense/system')->item(0);
		$value = $system === null ? null : XmlFields::optionalText($system, 'domain');
		return $value === null || $value === '' ? self::FALLBACK_DOMAIN : self::domain($value);
	}

	private static function globalEnabled(DOMDocument $doc): bool {
		$nodes = (new DOMXPath($doc))->query('/freesense/kea/earlydnsreg');
		if ($nodes->length > 1 || ($nodes->length === 1 && XmlFields::text($nodes->item(0)) !== '')) {
			throw new InvalidArgumentException('Expected one empty Kea early registration setting.');
		}
		return $nodes->length === 1;
	}

	public static function global(DOMDocument $doc): array {
		$enabled = self::globalEnabled($doc);
		$domain = self::systemDomain($doc);
		return ['enabled'=>$enabled, 'systemDomain'=>$domain, 'revision'=>hash('sha256', json_encode([$enabled, $domain], JSON_THROW_ON_ERROR))];
	}

	public static function replace(DOMDocument $doc, string $revision, bool $enabled): array {
		$before = self::global($doc);
		if (!hash_equals($before['revision'], $revision)) { throw new DomainException('Registration settings changed. Refresh before saving.'); }
		if ($before['enabled'] !== $enabled) {
			$xpath = new DOMXPath($doc);
			if ($enabled) {
				$kea = $xpath->query('/freesense/kea')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('kea'));
				$kea->appendChild($doc->createElement('earlydnsreg'));
			} else {
				$xpath->query('/freesense/kea/earlydnsreg')->item(0)->remove();
			}
		}
		self::records($doc, []);
		return self::global($doc);
	}

	public static function enabled(bool $global, string $subnet, ?string $mapping): bool {
		$policy = $mapping === null || $mapping === 'default' ? $subnet : $mapping;
		return $policy === 'default' ? $global : $policy === 'enable';
	}

	public static function name(string $host, string $domain): string {
		try { return HostOverrides::name(['host'=>$host, 'domain'=>$domain]); }
		catch (InvalidArgumentException) { throw new InvalidField('registrationDomain', 'A reservation hostname and its effective domain must fit one DNS name.'); }
	}

	/** Emit every explicit host before registrations so a later address on a shared name cannot displace an explicit PTR. */
	public static function records(DOMDocument $doc, array $overrides): array {
		$records = [];
		foreach ($overrides as $name=>$addresses) { $records[] = [$name, $addresses]; }
		$path = new DOMXPath($doc);
		$seen = $overrides;
		$static = $path->query('/freesense/unbound/regdhcpstatic')->length > 0;
		if (!$path->evaluate('boolean(/freesense/dhcpd/*/staticmap)')) { return self::records6($doc, $records, $seen, $static); }
		$global = self::globalEnabled($doc);
		$systemDomain = null;
		foreach (ScopeSettings::all($doc) as $settings) {
			foreach ($settings->reservations as $row) {
				// "Register DHCP static mappings" (unbound/regdhcpstatic) registers every named reservation of an enabled server.
				if ($row->address === null || $row->hostname === null
					|| !(self::enabled($global, $settings->registrationPolicy, $row->registrationPolicy) || ($static && $settings->enabled))) {
					continue;
				}
				$domain = $row->registrationDomain ?? $row->options['domain'] ?? $settings->registrationDomain ?? $settings->options['domain']
					?? ($systemDomain ??= self::systemDomain($doc));
				$name = self::name($row->hostname, $domain);
				if (!in_array($row->address, $seen[$name] ?? [], true)) {
					$records[] = [$name, [$row->address]];
					$seen[$name][] = $row->address;
				}
			}
		}
		return self::records6($doc, $records, $seen, $static);
	}

	/**
	 * DHCPv6 static mappings (pinned kea6_earlydnsreg_mappings() and the dhcpdv6 part of system_hosts_dhcpd_entries()): a mapping
	 * with an address and host name registers by its early registration policy chain, or with "Register DHCP static mappings"
	 * when its server is enabled. Suffix addresses of tracking interfaces need the live prefix and are left to lease registration.
	 */
	private static function records6(DOMDocument $doc, array $records, array $seen, bool $static): array {
		$path = new DOMXPath($doc);
		$global = $path->query('/freesense/kea6/earlydnsreg')->length > 0;
		foreach ($path->query('/freesense/dhcpdv6/*') as $record) {
			$role = $record->nodeName;
			if ($path->evaluate("string(/freesense/interfaces/$role/ipaddrv6)") === 'track6') {
				continue;
			}
			$enabled = $path->query('enable', $record)->length > 0;
			$subnet = trim($path->evaluate('string(earlydnsregpolicy)', $record)) ?: 'default';
			$domain = trim($path->evaluate('string(domain)', $record));
			foreach ($path->query('staticmap', $record) as $map) {
				$address = trim($path->evaluate('string(ipaddrv6)', $map));
				$host = strtolower(trim($path->evaluate('string(hostname)', $map)));
				$policy = trim($path->evaluate('string(earlydnsregpolicy)', $map)) ?: 'default';
				if (!TextFormat::Ipv6->accepts($address) || !TextFormat::DnsLabel->accepts($host)
					|| !(self::enabled($global, in_array($subnet, self::POLICIES, true) ? $subnet : 'default',
						in_array($policy, self::POLICIES, true) ? $policy : 'default') || ($static && $enabled))) {
					continue;
				}
				try {
					$name = self::name($host, $domain !== '' ? self::domain($domain) : self::systemDomain($doc));
				} catch (InvalidArgumentException) {
					continue;
				}
				$address = inet_ntop(inet_pton($address));
				if (!in_array($address, $seen[$name] ?? [], true)) {
					$records[] = [$name, [$address]];
					$seen[$name][] = $address;
				}
			}
		}
		return $records;
	}
}
