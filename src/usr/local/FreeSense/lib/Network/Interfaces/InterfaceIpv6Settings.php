<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Network\Dhcp6\Dhcp6ClientSettings;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Validation\InvalidField;

/**
 * The IPv6 part of the per-interface page: the IPv6 Configuration Type and the DHCP6, SLAAC and Track IPv6 Interface options
 * in their pinned 1.2 element names. Static IPv6, 6rd and 6to4 keep their stored values (`keep`); static LAN and WAN routing
 * has its own page. An unchanged value keeps its element exactly as saved, so a 1.2 import re-saves byte for byte; a changed
 * type removes the DHCPv6, SLAAC and tracking elements of the old type, as 1.2 did.
 */
final readonly class InterfaceIpv6Settings {
	public const array TYPES = ['none', 'dhcp6', 'slaac', '6rd', '6to4', 'track6', 'keep'];
	/** dhcp6-ia-pd-len choices: the stored sla-len and the prefix length the page shows. */
	public const array PD_LENGTHS = ['none' => 'None', '16' => '48', '15' => '49', '14' => '50', '13' => '51', '12' => '52', '11' => '53',
		'10' => '54', '9' => '55', '8' => '56', '7' => '57', '6' => '58', '5' => '59', '4' => '60', '3' => '61', '2' => '62', '1' => '63', '0' => '64'];
	public const array VLAN_PRIORITIES = ['' => 'None', 'bk' => 'Background (BK, 0)', 'be' => 'Best Effort (BE, 1)', 'ee' => 'Excellent Effort (EE, 2)',
		'ca' => 'Critical Applications (CA, 3)', 'vi' => 'Video (VI, 4)', 'vo' => 'Voice (VO, 5)', 'ic' => 'Internetwork Control (IC, 6)',
		'nc' => 'Network Control (NC, 7)'];
	/** Text fields of the advanced panel and their byte limits. */
	public const array TEXT_LIMITS = [
		'adv_dhcp6_interface_statement_send_options' => 1024, 'adv_dhcp6_interface_statement_request_options' => 1024,
		'adv_dhcp6_interface_statement_script' => 255, 'adv_dhcp6_id_assoc_statement_address_id' => 10,
		'adv_dhcp6_id_assoc_statement_address' => 39, 'adv_dhcp6_id_assoc_statement_address_pltime' => 10,
		'adv_dhcp6_id_assoc_statement_address_vltime' => 10, 'adv_dhcp6_id_assoc_statement_prefix_id' => 10,
		'adv_dhcp6_id_assoc_statement_prefix' => 43, 'adv_dhcp6_id_assoc_statement_prefix_pltime' => 10,
		'adv_dhcp6_id_assoc_statement_prefix_vltime' => 10, 'adv_dhcp6_prefix_interface_statement_sla_id' => 10,
		'adv_dhcp6_prefix_interface_statement_sla_len' => 3, 'adv_dhcp6_prefix_selected_interface' => 32,
		'adv_dhcp6_authentication_statement_authname' => 64, 'adv_dhcp6_authentication_statement_protocol' => 32,
		'adv_dhcp6_authentication_statement_algorithm' => 32, 'adv_dhcp6_authentication_statement_rdm' => 32,
		'adv_dhcp6_key_info_statement_keyname' => 64, 'adv_dhcp6_key_info_statement_realm' => 128,
		'adv_dhcp6_key_info_statement_keyid' => 10, 'adv_dhcp6_key_info_statement_secret' => 256,
		'adv_dhcp6_key_info_statement_expire' => 16, 'adv_dhcp6_config_file_override_path' => 255,
	];
	/** The write-only advanced field: never sent to the browser; an empty submission keeps the stored value. */
	public const string SECRET = 'adv_dhcp6_key_info_statement_secret';
	/** Every element this editor owns (1.2 unsets the same list when the IPv6 type changes). */
	public const array OWNED = ['dhcp6-ia-pd-len', 'dhcp6cvpt', 'slaacusev4iface', 'track6-interface', 'track6-prefix-id',
		'prefix-6rd', 'gateway-6rd', 'prefix-6rd-v4plen',
		...Dhcp6ClientSettings::FLAGS, ...Dhcp6ClientSettings::ADVANCED, 'adv_dhcp6_config_file_override_path'];
	private const array MODE_WORDS = ['dhcp6', 'slaac', '6rd', '6to4', 'track6'];

	/** The values the page shows, by form field. */
	public static function read(DOMDocument $doc, DOMElement $element): array {
		$path = new DOMXPath($doc);
		$text = static fn(string $name): string => trim($path->evaluate('string(./*[local-name()="' . $name . '"])', $element));
		$has = static fn(string $name): bool => $path->query('./*[local-name()="' . $name . '"]', $element)->length > 0;
		$mode = $text('ipaddrv6');
		$values = ['type6' => match (true) { $mode === '' || $mode === 'none' => 'none', in_array($mode, self::MODE_WORDS, true) => $mode, default => 'keep' }];
		foreach (Dhcp6ClientSettings::FLAGS as $name) {
			$values[$name] = $has($name);
		}
		$values['slaacusev4iface'] = $has('slaacusev4iface');
		$length = $text('dhcp6-ia-pd-len');
		$values['dhcp6-ia-pd-len'] = isset(self::PD_LENGTHS[$length]) ? $length : 'none';
		$priority = $text('dhcp6cvpt');
		$values['dhcp6cvpt'] = isset(self::VLAN_PRIORITIES[$priority]) ? $priority : '';
		foreach (Dhcp6ClientSettings::ADVANCED as $name) {
			$values[$name] = in_array($name, Dhcp6ClientSettings::ADVANCED_SWITCHES, true) ? $text($name) !== '' : $text($name);
		}
		$values['adv_dhcp6_config_file_override_path'] = $text('adv_dhcp6_config_file_override_path');
		$values[self::SECRET] = '';
		$values['track6-interface'] = $text('track6-interface');
		$id = $text('track6-prefix-id');
		$values['track6-prefix-id--hex'] = preg_match('/\A[0-9]{1,10}\z/D', $id) === 1 ? dechex((int)$id) : '0';
		$values['prefix-6rd'] = $text('prefix-6rd');
		$values['gateway-6rd'] = $text('gateway-6rd');
		$v4 = $text('prefix-6rd-v4plen');
		$values['prefix-6rd-v4plen'] = preg_match('/\A(?:[0-9]|[12][0-9]|3[0-2])\z/D', $v4) === 1 ? $v4 : '0';
		return $values;
	}

	/** True when a secret is stored (the page shows "stored" instead of the value). */
	public static function secretStored(DOMDocument $doc, DOMElement $element): bool {
		return trim((new DOMXPath($doc))->evaluate('string(./' . self::SECRET . ')', $element)) !== '';
	}

	/**
	 * Interfaces another one can track: enabled DHCPv6 interfaces other than this one, with the highest prefix ID their
	 * delegation size allows (2^sla-len - 1, 0 without a size).
	 * @return list<array{role:string,label:string,maxPrefixId:int}>
	 */
	public static function trackable(DOMDocument $doc, string $role): array {
		$path = new DOMXPath($doc);
		$list = [];
		// The pinned build_ipv6interface_list: DHCPv6, 6rd and 6to4 interfaces; the room is 1.2 calculate_ipv6_delegation_length.
		foreach ($path->query('/freesense/interfaces/*[ipaddrv6="dhcp6" or ipaddrv6="6rd" or ipaddrv6="6to4"]') as $other) {
			if (!$other instanceof DOMElement || $other->tagName === $role || !InterfaceBinding::validRole($other->tagName)) {
				continue;
			}
			$type = trim($path->evaluate('string(ipaddrv6)', $other));
			$bits = match ($type) {
				'6to4' => 16,
				'6rd' => self::sixRdRoom(trim($path->evaluate('string(prefix-6rd)', $other)), trim($path->evaluate('string(prefix-6rd-v4plen)', $other))),
				default => preg_match('/\A(?:[0-9]|1[0-6])\z/D', $length = trim($path->evaluate('string(dhcp6-ia-pd-len)', $other))) === 1 ? (int)$length : 0,
			};
			$descr = trim($path->evaluate('string(descr)', $other));
			$list[] = ['role' => $other->tagName, 'label' => $descr !== '' ? $descr : strtoupper($other->tagName),
				'maxPrefixId' => $bits <= 0 ? 0 : ($bits >= 31 ? 0x7fffffff : (1 << $bits) - 1)];
		}
		return $list;
	}

	/** The bits a 6rd delegation leaves for the prefix ID: 64 - (prefix length + 32 - IPv4 prefix length). */
	private static function sixRdRoom(string $prefix, string $v4plen): int {
		$length = (int)(explode('/', $prefix, 2)[1] ?? 64);
		return 64 - ($length + 32 - (int)$v4plen);
	}

	/** Validate a submission and write it into the staged interface record. Nothing is written before every check passed. */
	public static function save(DOMDocument $doc, DOMElement $element, string $role, array $values, array $current): void {
		$type = $values['type6'];
		if (!in_array($type, self::TYPES, true) || ($type === 'keep' && $current['type6'] !== 'keep')) {
			throw new InvalidField('type6', 'Choose how this interface gets its IPv6 address.');
		}
		if ($type === 'keep') {
			return;
		}
		if (in_array($type, self::MODE_WORDS, true) && $current['type6'] !== $type
			&& (new DOMXPath($doc))->query('/freesense/routing6')->length > 0) {
			throw new InvalidField('type6', 'Static IPv6 routing owns IPv6 on LAN and WAN. Clear it on the Static IPv6 page first.');
		}
		$wanted = self::wanted($doc, $role, $type, $values);
		if ($current['type6'] !== $type) {
			foreach (self::OWNED as $name) {
				InterfaceAssignments::put($element, $name, null);
			}
		}
		InterfaceAssignments::put($element, 'ipaddrv6', $type === 'none' ? null : $type);
		if ($type === 'none') {
			InterfaceAssignments::put($element, 'subnetv6', null);
		}
		$stored = self::read($doc, $element);
		foreach ($wanted as $name => $value) {
			$field = $name === 'track6-prefix-id' ? 'track6-prefix-id--hex' : $name;
			$same = $name === 'track6-prefix-id' ? ($value !== null && $stored[$field] === dechex((int)$value)) : self::same($stored[$field] ?? null, $value);
			if ($name === self::SECRET && $value === '') {
				continue; // write-only: an empty submission keeps the stored secret.
			}
			if ($same) {
				continue;
			}
			if ($value === '') {
				// A switch is an empty element, as 1.2 wrote it.
				InterfaceAssignments::put($element, $name, null);
				$element->appendChild($doc->createElement($name));
			} else {
				InterfaceAssignments::put($element, $name, $value);
			}
		}
	}

	/** @return array<string,?string> element values to store for the chosen type (null removes, '' is an empty switch) */
	private static function wanted(DOMDocument $doc, string $role, string $type, array $values): array {
		$wanted = [];
		if ($type === 'dhcp6') {
			$length = $values['dhcp6-ia-pd-len'];
			if (!isset(self::PD_LENGTHS[$length])) {
				throw new InvalidField('dhcp6-ia-pd-len', 'Choose a listed prefix delegation size.');
			}
			if ($values['dhcp6-ia-pd-send-hint'] && $length === 'none') {
				throw new InvalidField('dhcp6-ia-pd-send-hint', 'DHCPv6 Prefix Delegation size must be provided when Send IPv6 prefix hint flag is checked.');
			}
			if (!isset(self::VLAN_PRIORITIES[$values['dhcp6cvpt']])) {
				throw new InvalidField('dhcp6cvpt', 'Choose a listed VLAN priority.');
			}
			foreach (Dhcp6ClientSettings::FLAGS as $name) {
				$wanted[$name] = $values[$name] ? '' : null;
			}
			$wanted['dhcp6-ia-pd-len'] = $length;
			$wanted['dhcp6cvpt'] = $values['dhcp6cvpt'] === '' ? null : $values['dhcp6cvpt'];
			foreach (['adv_dhcp6_id_assoc_statement_address_id', 'adv_dhcp6_id_assoc_statement_prefix_id',
				'adv_dhcp6_prefix_interface_statement_sla_id', 'adv_dhcp6_prefix_interface_statement_sla_len'] as $name) {
				if ($values[$name] !== '' && preg_match('/\A[0-9]{1,10}\z/D', $values[$name]) !== 1) {
					throw new InvalidField($name, 'Enter a whole number or leave it empty.');
				}
			}
			foreach (['adv_dhcp6_id_assoc_statement_address_pltime', 'adv_dhcp6_id_assoc_statement_address_vltime',
				'adv_dhcp6_id_assoc_statement_prefix_pltime', 'adv_dhcp6_id_assoc_statement_prefix_vltime'] as $name) {
				if ($values[$name] !== '' && $values[$name] !== 'infinity' && preg_match('/\A[0-9]{1,10}\z/D', $values[$name]) !== 1) {
					throw new InvalidField($name, 'Enter a number of seconds, infinity, or leave it empty.');
				}
			}
			$address = $values['adv_dhcp6_id_assoc_statement_address'];
			if ($address !== '' && filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
				throw new InvalidField('adv_dhcp6_id_assoc_statement_address', 'Enter an IPv6 address or leave it empty.');
			}
			foreach (Dhcp6ClientSettings::ADVANCED as $name) {
				if (in_array($name, Dhcp6ClientSettings::ADVANCED_SWITCHES, true)) {
					$wanted[$name] = $values[$name] ? 'Selected' : null;
					continue;
				}
				$text = $values[$name];
				if (preg_match('/[\x00-\x1f\x7f]/', $text) === 1) {
					throw new InvalidField($name, 'Control characters are not allowed.');
				}
				$wanted[$name] = $text === '' ? null : $text;
			}
			$override = $values['adv_dhcp6_config_file_override_path'];
			if ($override !== '' && preg_match('~\A/[A-Za-z0-9._/-]{1,254}\z~D', $override) !== 1) {
				throw new InvalidField('adv_dhcp6_config_file_override_path', 'Enter an absolute file path.');
			}
			$wanted['adv_dhcp6_config_file_override_path'] = $override === '' ? null : $override;
		} elseif ($type === '6rd') {
			$prefix = trim($values['prefix-6rd']);
			[$network, $length] = array_pad(explode('/', $prefix, 2), 2, '');
			if (filter_var($network, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false || preg_match('/\A(?:[1-9]|[1-5][0-9]|6[0-4])\z/D', $length) !== 1) {
				throw new InvalidField('prefix-6rd', '6RD Prefix must be a valid IPv6 prefix.');
			}
			if (filter_var(trim($values['gateway-6rd']), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
				throw new InvalidField('gateway-6rd', '6RD Border Relay must be an IPv4 address.');
			}
			if (preg_match('/\A(?:[0-9]|[12][0-9]|3[0-2])\z/D', $values['prefix-6rd-v4plen']) !== 1) {
				throw new InvalidField('prefix-6rd-v4plen', 'Choose a 6RD IPv4 prefix length from 0 to 32.');
			}
			if ((int)$length + 32 - (int)$values['prefix-6rd-v4plen'] > 64) {
				throw new InvalidField('prefix-6rd-v4plen', 'The 6RD prefix and the IPv4 bits exceed 64 bits.');
			}
			$path = new DOMXPath($doc);
			foreach ($path->query('/freesense/interfaces/*[ipaddrv6="6rd"]') as $other) {
				if ($other instanceof DOMElement && $other->tagName !== $role && trim($path->evaluate('string(prefix-6rd)', $other)) === $prefix) {
					throw new InvalidField('prefix-6rd', 'Only one interface can be configured within a single 6rd prefix.');
				}
			}
			$wanted += ['prefix-6rd' => $prefix, 'gateway-6rd' => trim($values['gateway-6rd']), 'prefix-6rd-v4plen' => $values['prefix-6rd-v4plen']];
		} elseif ($type === '6to4') {
			$path = new DOMXPath($doc);
			foreach ($path->query('/freesense/interfaces/*[ipaddrv6="6to4"]') as $other) {
				if ($other instanceof DOMElement && $other->tagName !== $role) {
					throw new InvalidField('type6', 'Only one interface can be configured as 6to4.');
				}
			}
		} elseif ($type === 'slaac') {
			$wanted['slaacusev4iface'] = $values['slaacusev4iface'] ? '' : null;
		} elseif ($type === 'track6') {
			$wanted += self::tracking($doc, $role, $values);
		}
		return $wanted;
	}

	/** @return array{track6-interface:string,track6-prefix-id:string} */
	private static function tracking(DOMDocument $doc, string $role, array $values): array {
		$target = $values['track6-interface'];
		$choices = array_column(self::trackable($doc, $role), null, 'role');
		if (!isset($choices[$target])) {
			throw new InvalidField('track6-interface', 'A valid interface to track must be selected.');
		}
		$hex = strtolower(trim($values['track6-prefix-id--hex']));
		$hex = $hex === '' ? '0' : $hex;
		if (preg_match('/\A[0-9a-f]{1,8}\z/D', $hex) !== 1) {
			throw new InvalidField('track6-prefix-id--hex', 'A valid hexadecimal number must be entered for the IPv6 prefix ID.');
		}
		$id = (int)hexdec($hex);
		$max = $choices[$target]['maxPrefixId'];
		if ($id > $max) {
			throw new InvalidField('track6-prefix-id--hex', sprintf('The specified IPv6 Prefix ID is out of range. (%s) - (0) - (%x)', $target, $max));
		}
		$path = new DOMXPath($doc);
		foreach ($path->query('/freesense/interfaces/*[ipaddrv6="track6"]') as $other) {
			if ($other instanceof DOMElement && $other->tagName !== $role && trim($path->evaluate('string(track6-interface)', $other)) === $target
				&& (int)trim($path->evaluate('string(track6-prefix-id)', $other)) === $id) {
				$descr = trim($path->evaluate('string(descr)', $other));
				throw new InvalidField('track6-prefix-id--hex', sprintf('This track6 prefix ID is already being used in %s.', $descr !== '' ? $descr : strtoupper($other->tagName)));
			}
		}
		return ['track6-interface' => $target, 'track6-prefix-id' => (string)$id];
	}

	private static function same(mixed $stored, ?string $wanted): bool {
		if (is_bool($stored)) {
			return $stored === ($wanted !== null);
		}
		return ($stored ?? '') === ($wanted ?? '');
	}
}
