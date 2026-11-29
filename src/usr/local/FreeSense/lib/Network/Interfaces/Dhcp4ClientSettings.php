<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use DOMElement;
use DOMXPath;
use FreeSense\Validation\InvalidField;

/**
 * The DHCP client settings of one interface, with the pinned 1.2 element names. Every value ends up in a dhclient.conf
 * read by a root daemon, so each has a shape that cannot close its statement or add another one.
 */
final class Dhcp4ClientSettings {
	public const array TIMINGS = ['adv_dhcp_pt_timeout' => 'timeout', 'adv_dhcp_pt_retry' => 'retry',
		'adv_dhcp_pt_select_timeout' => 'select-timeout', 'adv_dhcp_pt_reboot' => 'reboot',
		'adv_dhcp_pt_backoff_cutoff' => 'backoff-cutoff', 'adv_dhcp_pt_initial_interval' => 'initial-interval'];
	public const array FLAGS = ['adv_dhcp_config_advanced', 'adv_dhcp_config_file_override', 'dhcpvlanenable'];
	/** Element name to maximum bytes. */
	public const array TEXTS = ['dhcphostname' => 255, 'alias-address' => 15, 'alias-subnet' => 2, 'dhcprejectfrom' => 255,
		'adv_dhcp_pt_values' => 16, 'adv_dhcp_pt_timeout' => 9, 'adv_dhcp_pt_retry' => 9, 'adv_dhcp_pt_select_timeout' => 9,
		'adv_dhcp_pt_reboot' => 9, 'adv_dhcp_pt_backoff_cutoff' => 9, 'adv_dhcp_pt_initial_interval' => 9,
		'adv_dhcp_send_options' => 2048, 'adv_dhcp_request_options' => 2048, 'adv_dhcp_required_options' => 2048,
		'adv_dhcp_option_modifiers' => 2048, 'adv_dhcp_config_file_override_path' => 255, 'dhcpcvpt' => 2];
	public const array PRESETS = ['', 'DHCP', 'Clear', 'FreeSense', 'SavedCfg'];
	public const array VLAN_PRIORITIES = ['bk' => 0, 'be' => 1, 'ee' => 2, 'ca' => 3, 'vi' => 4, 'vo' => 5, 'ic' => 6, 'nc' => 7];
	private const array MODIFIERS = ['default', 'supersede', 'prepend', 'append'];

	/**
	 * The observed addresses of a DHCP interface without the fixed alias its client adds.
	 * @param list<array<string,mixed>> $addresses
	 * @return list<array<string,mixed>>
	 */
	public static function withoutAlias(\DOMDocument $doc, string $role, array $addresses): array {
		$alias = trim((string)(new DOMXPath($doc))->evaluate("string(/freesense/interfaces/$role/alias-address)"));
		return $alias === '' ? $addresses
			: array_values(array_filter($addresses, static fn(array $entry): bool => ($entry['address'] ?? '') !== $alias));
	}

	/** @return array<string,bool|string> every field, as saved */
	public static function read(DOMElement $element): array {
		$path = new DOMXPath($element->ownerDocument);
		$values = [];
		foreach (self::FLAGS as $name) {
			$values[$name] = $path->query('./' . $name, $element)->length > 0;
		}
		foreach (array_keys(self::TEXTS) as $name) {
			$values[$name] = trim((string)$path->evaluate("string(./$name)", $element));
		}
		return $values;
	}

	/**
	 * Check and write the fields present in `$values`; an absent field keeps the saved one.
	 * @param array<string,mixed> $values
	 */
	public static function save(DOMElement $element, array $values): void {
		$current = self::read($element);
		$next = $current;
		foreach (self::FLAGS as $name) {
			if (array_key_exists($name, $values)) {
				$next[$name] = $values[$name] === true;
			}
		}
		foreach (array_keys(self::TEXTS) as $name) {
			if (array_key_exists($name, $values)) {
				$next[$name] = trim((string)$values[$name]);
			}
			// An unchanged value stays as stored (an imported one may predate a rule); the writer skips what it cannot use.
			if ($next[$name] !== $current[$name] && ($error = self::error($name, $next[$name])) !== null) {
				throw new InvalidField($name, $error);
			}
		}
		if ($next['alias-address'] !== '' && $next['alias-subnet'] === '') {
			$next['alias-subnet'] = '32';
		}
		if ($next['alias-address'] === '' && $current['alias-address'] !== '') {
			$next['alias-subnet'] = '';
		}
		if ($next['adv_dhcp_config_file_override'] && !$current['adv_dhcp_config_file_override'] && $next['adv_dhcp_config_file_override_path'] === '') {
			throw new InvalidField('adv_dhcp_config_file_override_path', 'Enter the configuration file that overrides the DHCP client settings.');
		}
		foreach (self::FLAGS as $name) {
			if ($next[$name] !== $current[$name]) {
				InterfaceAssignments::put($element, $name, $next[$name] ? 'yes' : null);
			}
		}
		foreach (array_keys(self::TEXTS) as $name) {
			if ($next[$name] !== $current[$name]) {
				InterfaceAssignments::put($element, $name, $next[$name] === '' ? null : $next[$name]);
			}
		}
	}

	/** Why a value cannot be used, or null. An empty value is not written. */
	public static function error(string $name, string $value): ?string {
		if ($value === '') {
			return null;
		}
		if (strlen($value) > self::TEXTS[$name] || preg_match('/[\x00-\x1f\x7f]/', $value) === 1) {
			return 'The value is too long or has control characters.';
		}
		if (isset(self::TIMINGS[$name])) {
			return ctype_digit($value) ? null : 'Enter a whole number of seconds, or leave it empty.';
		}
		return match ($name) {
			'dhcphostname' => strpbrk($value, '"\\') === false ? null : 'Quotes and backslashes are not allowed.',
			'alias-address' => filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? null : 'A valid alias IP address must be specified.',
			'alias-subnet' => ctype_digit($value) && (int)$value >= 1 && (int)$value <= 32 ? null : 'A valid alias subnet bit count must be specified.',
			'dhcprejectfrom' => self::addresses($value) !== null ? null : 'Enter IPv4 addresses separated by commas.',
			'adv_dhcp_pt_values' => in_array($value, self::PRESETS, true) ? null : 'Choose a listed preset.',
			'dhcpcvpt' => isset(self::VLAN_PRIORITIES[$value]) ? null : 'Choose a listed priority.',
			'adv_dhcp_config_file_override_path' => preg_match('~\A(/[A-Za-z0-9_.-]+)+\z~D', $value) === 1 && !str_contains($value, '..')
				? null : 'Enter an absolute file path.',
			'adv_dhcp_option_modifiers' => self::statement($value) && array_all(self::split($value),
				static fn(string $part): bool => in_array(explode(' ', $part, 2)[0], self::MODIFIERS, true))
				? null : 'Each entry starts with default, supersede, prepend or append.',
			default => self::statement($value) ? null : 'Use option names and values separated by commas; braces and semicolons are not allowed.',
		};
	}

	/** @return ?list<string> */
	public static function addresses(string $value): ?array {
		$addresses = array_map('trim', explode(',', $value));
		return array_all($addresses, static fn(string $item): bool => filter_var($item, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false)
			? $addresses : null;
	}

	/** Comma separated parts; a quoted string keeps its commas. @return list<string> */
	public static function split(string $value): array {
		preg_match_all('/(?:[^",]|"[^"]*")+/', $value, $matches);
		return array_values(array_filter(array_map('trim', $matches[0]), static fn(string $part): bool => $part !== ''));
	}

	/** Quoted strings and `{substitutions}` aside, only characters that cannot end or open a statement. */
	private static function statement(string $value): bool {
		$rest = (string)preg_replace(['/"[^"\\\\]*"/', '/\{[a-zA-Z0-9_ :.-]{1,32}\}/'], ' ', $value);
		return preg_match('/\A[A-Za-z0-9 _.,:=\/%+-]*\z/D', $rest) === 1;
	}
}
