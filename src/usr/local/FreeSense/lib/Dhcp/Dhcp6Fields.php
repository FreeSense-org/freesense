<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMElement;
use FreeSense\Config\XmlFields;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * The pinned 1.2 field set of one DHCPv6 interface or additional pool (services_dhcp.inc dhcp6_server_form/_save, Kea branch),
 * read from and written to its XML record. Values use the form names; the XML keeps the pinned element names.
 */
final class Dhcp6Fields {
	public const array POLICIES = ['default', 'enable', 'disable'];
	public const array DENY = ['disabled', 'enabled', 'class'];
	public const int MAX_SERVERS = 4;
	public const int MAX_CUSTOM = 65536;

	/** @return array<string,mixed> form values of an interface record (or a pool record when $pool) */
	public static function read(DOMElement $record, bool $pool): array {
		$text = static fn(string $name): ?string => self::scalar($record, $name);
		$range = XmlFields::child($record, 'range');
		$deny = $text('denyunknown');
		$values = [
			'rangeFrom' => $range === null ? '' : (self::scalar($range, 'from') ?? ''),
			'rangeTo' => $range === null ? '' : (self::scalar($range, 'to') ?? ''),
			'denyUnknown' => $deny === null ? 'disabled' : ($deny === 'class' ? 'class' : 'enabled'),
			'domain' => $text('domain') ?? '', 'domainSearchList' => $text('domainsearchlist') ?? '',
			'dns' => self::repeated($record, 'dnsserver'), 'ntp' => self::repeated($record, 'ntpserver'),
			'netboot' => $text('netboot') !== null, 'bootfileUrl' => $text('bootfile_url') ?? '',
			'customKeaConfig' => self::decodeCustom($text('custom_kea_config')),
		];
		if ($pool) {
			return $values + ['description' => $text('descr') ?? ''];
		}
		return $values + [
			'enabled' => $text('enable') !== null,
			'dnsRegistration' => self::policy($text('dnsregpolicy')), 'earlyDnsRegistration' => self::policy($text('earlydnsregpolicy')),
			'pdPrefix' => $text('pdprefix') ?? '', 'pdPrefixLength' => self::integer($text('pdprefixlen')),
			'pdDelegatedLength' => self::integer($text('pddellen')),
			'dnsEnabled' => $text('dhcp6c-dns') !== 'disabled',
			'defaultLease' => self::integer($text('defaultleasetime')), 'maxLease' => self::integer($text('maxleasetime')),
		];
	}

	/** Write validated values in place; unknown and router advertisement fields stay untouched. */
	public static function write(DOMElement $record, array $values, bool $pool): void {
		$edit = new XmlEdit($record);
		if (!$pool) {
			$edit->flag('enable', $values['enabled']);
			$edit->text('dnsregpolicy', $values['dnsRegistration'] === 'default' && $edit->children('dnsregpolicy') === [] ? null : $values['dnsRegistration']);
			$edit->text('earlydnsregpolicy', $values['earlyDnsRegistration'] === 'default' && $edit->children('earlydnsregpolicy') === [] ? null : $values['earlyDnsRegistration']);
			if ($values['pdPrefix'] !== '') {
				$edit->text('pdprefix', $values['pdPrefix']);
				$edit->text('pdprefixlen', (string)$values['pdPrefixLength']);
				$edit->text('pddellen', (string)$values['pdDelegatedLength']);
			} else {
				foreach (['pdprefix', 'pdprefixlen', 'pddellen'] as $name) {
					$edit->text($name, null);
				}
			}
			$edit->text('dhcp6c-dns', $values['dnsEnabled'] ? 'enabled' : 'disabled');
			$edit->text('defaultleasetime', $values['defaultLease'] === null ? ($edit->children('defaultleasetime') === [] ? null : '') : (string)$values['defaultLease']);
			$edit->text('maxleasetime', $values['maxLease'] === null ? ($edit->children('maxleasetime') === [] ? null : '') : (string)$values['maxLease']);
		} else {
			$edit->text('descr', $values['description']);
		}
		$edit->text('denyunknown', $values['denyUnknown'] === 'disabled' ? null : $values['denyUnknown']);
		$edit->nested('range', ['from' => $values['rangeFrom'], 'to' => $values['rangeTo']]);
		$edit->repeated('dnsserver', $values['dns']);
		$edit->text('domain', self::keep($edit, 'domain', $values['domain']));
		$edit->text('domainsearchlist', self::keep($edit, 'domainsearchlist', $values['domainSearchList']));
		$edit->repeated('ntpserver', $values['ntp']);
		$edit->flag('netboot', $values['netboot']);
		$edit->text('bootfile_url', self::keep($edit, 'bootfile_url', $values['bootfileUrl']));
		$edit->text('custom_kea_config', $values['customKeaConfig'] === '' && $edit->children('custom_kea_config') === [] ? null : base64_encode($values['customKeaConfig']));
	}

	/** An empty value keeps an existing empty element (the pinned page always writes it) and adds none. */
	private static function keep(XmlEdit $edit, string $name, string $value): ?string {
		return $value === '' && $edit->children($name) === [] ? null : $value;
	}

	/** Field checks shared by interfaces and pools; prefix, range and overlap checks need the interface and belong to Dhcp6Settings. */
	public static function validate(array $values, bool $pool): array {
		foreach (['rangeFrom', 'rangeTo'] as $name) {
			if ($values[$name] !== '' && !TextFormat::Ipv6->accepts($values[$name])) {
				throw new InvalidField($name, 'A valid range must be specified.');
			}
		}
		if (($values['rangeFrom'] === '') !== ($values['rangeTo'] === '')) {
			throw new InvalidField('rangeTo', 'Range From and Range To must both be entered.');
		}
		if ($values['rangeFrom'] !== '' && !IpLiteral::orderedHosts($values['rangeFrom'], $values['rangeTo'])) {
			throw new InvalidField('rangeTo', 'The range is invalid (first element higher than second element).');
		}
		if (!in_array($values['denyUnknown'], self::DENY, true)) {
			throw new InvalidField('denyUnknown', 'Choose which clients may use this pool.');
		}
		foreach (['dns' => 'DNS servers', 'ntp' => 'NTP servers'] as $name => $label) {
			if (!array_is_list($values[$name]) || count($values[$name]) > self::MAX_SERVERS) {
				throw new InvalidField($name, "Enter up to four $label.");
			}
			foreach ($values[$name] as $server) {
				if (!is_string($server) || !TextFormat::Ipv6->accepts($server)) {
					throw new InvalidField($name, "A valid IPv6 address must be specified for each of the $label.");
				}
			}
		}
		if ($values['domain'] !== '' && !TextFormat::DnsDomain->accepts($values['domain'])) {
			throw new InvalidField('domain', 'A valid domain name must be specified for the DNS domain.');
		}
		foreach (self::searchList($values['domainSearchList']) as $domain) {
			if (!TextFormat::DnsDomain->accepts($domain)) {
				throw new InvalidField('domainSearchList', 'A valid domain search list must be specified.');
			}
		}
		if ($values['bootfileUrl'] !== '' && !preg_match('~\A(?:https?|tftp|ftp)://[\x21-\x7e]{1,500}\z~', $values['bootfileUrl'])) {
			throw new InvalidField('bootfileUrl', 'A valid URL must be specified for the network bootfile.');
		}
		KeaCustomConfig::decode($values['customKeaConfig'], 'customKeaConfig');
		if (!$pool) {
			foreach (['dnsRegistration', 'earlyDnsRegistration'] as $name) {
				if (!in_array($values[$name], self::POLICIES, true)) {
					throw new InvalidField($name, 'Choose the server, enabled or disabled registration policy.');
				}
			}
			foreach (['defaultLease' => 'default', 'maxLease' => 'maximum'] as $name => $label) {
				if ($values[$name] !== null && ($values[$name] < 60 || $values[$name] > 4294967295)) {
					throw new InvalidField($name, "The $label lease time must be at least 60 seconds.");
				}
			}
			if ($values['maxLease'] !== null && $values['maxLease'] < ($values['defaultLease'] ?? 7200)) {
				throw new InvalidField('maxLease', 'The maximum lease time must be the same value or greater than the default lease time.');
			}
			if ($values['pdPrefix'] !== '') {
				if (!TextFormat::Ipv6->accepts($values['pdPrefix'])) {
					throw new InvalidField('pdPrefix', 'Delegated prefix must be a valid IPv6 prefix.');
				}
				$length = $values['pdPrefixLength'];
				$delegated = $values['pdDelegatedLength'];
				if ($length === null || $length < 48 || $length > 64) {
					throw new InvalidField('pdPrefixLength', 'Delegated Prefix Length is not an integer in the required range.');
				}
				if ($delegated === null || $delegated < 48 || $delegated > 128) {
					throw new InvalidField('pdDelegatedLength', 'Delegated Length is not an integer in the required range.');
				}
				if ($delegated < $length) {
					throw new InvalidField('pdDelegatedLength', 'Delegated length must be greater than or equal to the prefix length.');
				}
				if (Dhcp6Prefix::networkOf($values['pdPrefix'], $length) !== inet_ntop(inet_pton($values['pdPrefix'])) . '/' . $length) {
					throw new InvalidField('pdPrefix', 'The delegated prefix must be the network address of its prefix length.');
				}
			}
		}
		return $values;
	}

	/** @return list<string> */
	public static function searchList(string $value): array {
		return $value === '' ? [] : array_values(array_filter(preg_split('/[ ;]+/', trim($value)) ?: [], static fn(string $item): bool => $item !== ''));
	}

	public static function scalar(DOMElement $record, string $name): ?string {
		$node = XmlFields::child($record, $name);
		return $node === null ? null : XmlFields::text($node);
	}

	/** @return list<string> */
	public static function repeated(DOMElement $record, string $name): array {
		$values = [];
		foreach ($record->childNodes as $node) {
			if ($node instanceof DOMElement && $node->tagName === $name && trim($node->textContent) !== '') {
				$values[] = trim($node->textContent);
			}
		}
		return $values;
	}

	private static function policy(?string $value): string {
		return in_array($value, self::POLICIES, true) ? $value : 'default';
	}

	private static function integer(?string $value): ?int {
		return $value !== null && preg_match('/\A[0-9]{1,10}\z/', $value) ? (int)$value : null;
	}

	public static function decodeCustom(?string $stored): string {
		if ($stored === null || $stored === '') {
			return '';
		}
		$text = base64_decode($stored, true);
		return is_string($text) && preg_match('//u', $text) ? $text : '';
	}
}
