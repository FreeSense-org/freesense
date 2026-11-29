<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMElement;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * The client options an interface scope, an additional pool and a static mapping share, under the pinned 1.2 element names.
 * Each level offers its own subset (SCOPE, POOL, MAPPING). A value that is not set is absent from the array.
 */
final class ScopeOptions {
	public const array DENY = ['disabled', 'enabled', 'class'];
	// The order is the order of the fields on the pages: the editors build their panels from it.
	private const array NAMES_AND_TIME = ['wins', 'domain', 'domainSearchList'];
	private const array SERVERS = ['ntp', 'tftp', 'ldap'];
	private const array BOOT_FILES = ['filename', 'filename32', 'filename64', 'filename32arm', 'filename64arm', 'uefiHttpBoot', 'rootPath'];
	public const array SCOPE = ['denyUnknown', 'ignoreClientIds', ...self::NAMES_AND_TIME, 'macAllow', 'macDeny', 'staticArp', ...self::SERVERS,
		'netboot', 'nextServer', ...self::BOOT_FILES, 'customKeaConfig'];
	public const array POOL = ['denyUnknown', 'macAllow', 'macDeny', 'gateway', 'dns', ...self::NAMES_AND_TIME, ...self::SERVERS, 'netboot',
		...self::BOOT_FILES, 'customKeaConfig'];
	public const array MAPPING = ['staticArpEntry', 'wins', 'dns', 'gateway', 'domain', 'domainSearchList', ...self::SERVERS, 'netboot', 'filename',
		'rootPath', 'customKeaConfig'];
	public const int MAX_MACS = 64;

	/** name => [element, kind, label, maximum] */
	public const array FIELDS = [
		'denyUnknown' => ['denyunknown', 'deny', 'Deny Unknown Clients', 8],
		'ignoreClientIds' => ['ignoreclientuids', 'flag', 'Ignore Client Identifiers', 0],
		'wins' => ['winsserver', 'servers', 'WINS Servers', 2],
		'dns' => ['dnsserver', 'servers', 'DNS Servers', 4],
		'gateway' => ['gateway', 'address', 'Gateway', 15],
		'domain' => ['domain', 'domain', 'Domain Name', 253],
		'domainSearchList' => ['domainsearchlist', 'search', 'Domain Search List', 1024],
		'staticArp' => ['staticarp', 'flag', 'Static ARP', 0],
		'staticArpEntry' => ['arp_table_static_entry', 'flag', 'ARP Table Static Entry', 0],
		'macAllow' => ['mac_allow', 'macs', 'MAC Allow', 1152],
		'macDeny' => ['mac_deny', 'macs', 'MAC Deny', 1152],
		'ntp' => ['ntpserver', 'servers', 'NTP Servers', 4],
		'tftp' => ['tftp', 'tftp', 'TFTP Server', 255],
		'ldap' => ['ldap', 'ldap', 'LDAP Server URI', 255],
		'netboot' => ['netboot', 'flag', 'Enable Network Booting', 0],
		'nextServer' => ['nextserver', 'address', 'Next Server', 15],
		'filename' => ['filename', 'file', 'Default BIOS File Name', 127],
		'filename32' => ['filename32', 'file', 'UEFI 32 bit File Name', 127],
		'filename64' => ['filename64', 'file', 'UEFI 64 bit File Name', 127],
		'filename32arm' => ['filename32arm', 'file', 'ARM 32 bit File Name', 127],
		'filename64arm' => ['filename64arm', 'file', 'ARM 64 bit File Name', 127],
		'uefiHttpBoot' => ['uefihttpboot', 'http', 'UEFI HTTPBoot URL', 127],
		'rootPath' => ['rootpath', 'file', 'Root Path', 127],
		'customKeaConfig' => ['custom_kea_config', 'custom', 'JSON Configuration', Dhcp6Fields::MAX_CUSTOM],
	];

	/** The descriptor fields of a command for the given names; all optional, so a request that omits one keeps it. */
	public static function schema(array $names): array {
		$address = ['type' => 'string', 'format' => 'ipv4Unicast', 'maxBytes' => 15];
		$fields = [];
		foreach ($names as $name) {
			[, $kind, $label, $max] = self::FIELDS[$name];
			$fields[$name] = match ($kind) {
				'flag' => ['type' => 'boolean'],
				'deny' => ['type' => 'enum', 'choices' => self::DENY],
				'servers' => ['type' => 'list', 'items' => $address, 'unique' => true, 'minItems' => 0, 'maxItems' => $max],
				default => ['type' => 'string', 'maxBytes' => $max],
			} + ['required' => false, 'label' => $label];
		}
		return $fields;
	}

	/** Checked, normalized values of the submitted names. An empty value stays in the result as '' or [] (it clears the setting). */
	public static function validate(array $input, array $names): array {
		$result = [];
		foreach ($names as $name) {
			if (!array_key_exists($name, $input)) {
				continue;
			}
			$result[$name] = self::value($name, $input[$name]);
		}
		return $result;
	}

	private static function value(string $name, mixed $value): mixed {
		[, $kind, $label, $max] = self::FIELDS[$name];
		$fail = static fn(string $message): InvalidField => new InvalidField($name, $message);
		if ($kind === 'flag') {
			return is_bool($value) ? $value : throw $fail("Choose whether $label is on.");
		}
		if ($kind === 'servers') {
			if (!is_array($value) || !array_is_list($value) || count($value) > $max
				|| !array_all($value, static fn(mixed $item): bool => is_string($item) && TextFormat::Ipv4Unicast->accepts($item))) {
				throw $fail("$label: enter up to $max unicast IPv4 addresses.");
			}
			return array_values(array_unique($value));
		}
		if (!is_string($value) || strlen($value) > $max) {
			throw $fail("$label is too long.");
		}
		if ($kind === 'custom') {
			KeaCustomConfig::decode($value, $name);
			return trim($value) === '' ? '' : $value;
		}
		$value = trim($value);
		if ($value === '') {
			return '';
		}
		return match ($kind) {
			'deny' => in_array($value, self::DENY, true) ? $value : throw $fail('Choose which clients are allowed.'),
			'address' => TextFormat::Ipv4Unicast->accepts($value) || ($name === 'gateway' && $value === 'none') ? $value : throw $fail("$label: enter an IPv4 address."),
			'domain' => TextFormat::DnsDomain->accepts($value) ? strtolower($value) : throw $fail('A valid domain name must be specified.'),
			'search' => implode(';', array_map(static fn(string $domain): string => TextFormat::DnsDomain->accepts($domain)
				? strtolower($domain) : throw $fail('Enter domain names separated by semicolons.'), Dhcp6Fields::searchList($value))),
			'macs' => self::macs($value) ?? throw $fail("$label: enter full or partial MAC addresses separated by commas."),
			'tftp' => preg_match('/\A[A-Za-z0-9._~:\/\[\]%-]+\z/', $value) === 1 ? $value : throw $fail('Enter an IP address, hostname or URL for the TFTP server.'),
			'ldap' => preg_match('~\Aldaps?://[\x21-\x7e]+\z~', $value) === 1 && !str_contains($value, ',,') ? $value
				: throw $fail('Enter a full LDAP URI such as ldap://ldap.example.com/dc=example,dc=com.'),
			'http' => preg_match('~\Ahttps?://[\x21-\x7e]+\z~', $value) === 1 ? $value : throw $fail('Enter an http:// or https:// URL.'),
			'file' => preg_match('/\A[\x20-\x7e]+\z/', $value) === 1 ? $value : throw $fail("$label may use printable ASCII characters."),
		};
	}

	/** The pinned comma separated list of full or partial MAC addresses. */
	private static function macs(string $value): ?string {
		$result = [];
		foreach (explode(',', $value) as $entry) {
			$mac = strtolower(str_replace('-', ':', trim($entry)));
			if ($mac === '') {
				continue;
			}
			if (preg_match('/\A[0-9a-f]{2}(?::[0-9a-f]{2}){0,5}\z/', $mac) !== 1) {
				return null;
			}
			$result[$mac] = true;
		}
		return count($result) > self::MAX_MACS ? null : implode(',', array_keys($result));
	}

	/** Whether the element holds one of the offered options. */
	public static function element(string $element, array $names): ?string {
		foreach ($names as $name) {
			if (self::FIELDS[$name][0] === $element) {
				return $name;
			}
		}
		return null;
	}

	/** The saved options of one record; elements outside the subset are left to the caller. */
	public static function read(DOMElement $record, array $names): array {
		$raw = [];
		foreach (XmlFields::elements($record) as $node) {
			$name = self::element($node->tagName, $names);
			if ($name === null) {
				continue;
			}
			$kind = self::FIELDS[$name][1];
			if ($kind === 'servers') {
				$text = XmlFields::text($node);
				if ($text !== '') {
					$raw[$name][] = $text;
				}
				continue;
			}
			if (array_key_exists($name, $raw)) {
				throw new InvalidField($name, 'A DHCP option is repeated.');
			}
			$text = XmlFields::text($node);
			$raw[$name] = match ($kind) {
				'flag' => true,
				'custom' => Dhcp6Fields::decodeCustom($text),
				// 1.2 stored a plain flag before the three choices: anything but the two other words means "any interface".
				'deny' => in_array($text, ['disabled', 'class'], true) ? $text : 'enabled',
				default => $text,
			};
		}
		$result = [];
		foreach (self::validate($raw, $names) as $name => $value) {
			if ($value !== '' && $value !== [] && $value !== false && !($name === 'denyUnknown' && $value === 'disabled')) {
				$result[$name] = $value;
			}
		}
		return $result;
	}

	/** Write validated values; names that are not in $values keep what the record holds. */
	public static function write(XmlEdit $edit, array $values): void {
		foreach ($values as $name => $value) {
			[$element, $kind] = self::FIELDS[$name];
			match ($kind) {
				'flag' => $edit->flag($element, $value),
				'servers' => $edit->repeated($element, $value),
				'custom' => $edit->text($element, $value === '' ? null : base64_encode($value)),
				'deny' => $edit->text($element, $value === 'disabled' ? null : $value),
				default => $edit->text($element, $value === '' ? null : $value),
			};
		}
	}

	/** The custom configuration is root-equivalent: only its grant holders may change it (1.2 kea_custom_config_editable). */
	public static function changesCustom(array $saved, array $values): bool {
		return array_key_exists('customKeaConfig', $values)
			&& trim(str_replace("\r\n", "\n", $values['customKeaConfig'])) !== trim(str_replace("\r\n", "\n", $saved['customKeaConfig'] ?? ''));
	}

	/** @return list<array<string,mixed>> the Kea `option-data` of these options; routers and DNS of a scope are added by its owner */
	public static function kea(array $values): array {
		$options = [];
		$add = static function (string $name, string $data, array $extra = []) use (&$options): void {
			$options[] = ['name' => $name, 'data' => $data] + $extra;
		};
		if (($values['gateway'] ?? 'none') !== 'none') {
			$add('routers', $values['gateway']);
		}
		if (isset($values['dns'])) {
			$add('domain-name-servers', implode(', ', $values['dns']));
		}
		if (isset($values['domain'])) {
			$add('domain-name', $values['domain'], ['always-send' => true]);
		}
		if (isset($values['domainSearchList'])) {
			$add('domain-search', implode(', ', Dhcp6Fields::searchList($values['domainSearchList'])), ['always-send' => true]);
		}
		if (isset($values['wins'])) {
			$add('netbios-name-servers', implode(', ', $values['wins']));
			$add('netbios-node-type', '8');
		}
		if (isset($values['ntp'])) {
			$add('ntp-servers', implode(', ', $values['ntp']));
		}
		if (isset($values['tftp'])) {
			$add('tftp-server-name', $values['tftp']);
		}
		if (isset($values['ldap'])) {
			$add('ldap-server', $values['ldap']);
		}
		if (isset($values['netboot'], $values['rootPath'])) {
			$add('root-path', $values['rootPath']);
		}
		return $options;
	}

	/**
	 * The pinned network boot file classes: one per client architecture, and the BIOS file for clients that match none.
	 * @return list<array<string,mixed>>
	 */
	public static function bootClasses(array $values, string $suffix): array {
		if (!isset($values['netboot'])) {
			return [];
		}
		$tests = ['uefiHttpBoot' => ['uefihttp', "substring(option[60].text, 0, 10) == 'HTTPClient'"],
			'filename32' => ['32', 'option[93].hex == 0x0006'], 'filename64' => ['64', 'option[93].hex == 0x0007 or option[93].hex == 0x0009'],
			'filename32arm' => ['32arm', 'option[93].hex == 0x000a'], 'filename64arm' => ['64arm', 'option[93].hex == 0x000b']];
		$classes = $others = [];
		$class = static fn(string $name, string $test, string $file): array => ['name' => $name, 'test' => $test,
			'only-in-additional-list' => true, 'option-data' => [['name' => 'boot-file-name', 'data' => $file]]];
		foreach ($tests as $field => [$architecture, $test]) {
			if (isset($values[$field])) {
				$name = "boot_{$architecture}_$suffix";
				$classes[] = $class($name, $test, $values[$field]);
				$others[] = "not member('$name')";
			}
		}
		if (isset($values['filename'])) {
			$classes[] = $class("boot_legacy_$suffix", $others === [] ? "member('ALL')" : implode(' and ', $others), $values['filename']);
		}
		return $classes;
	}

	/** The Kea class test of a MAC allow or deny entry, full or partial. */
	public static function macTest(string $mac): string {
		$hex = str_replace(':', '', $mac);
		return sprintf("substring(hexstring(pkt4.mac, ''), 0, %d) == '%s'", strlen($hex), $hex);
	}
}
