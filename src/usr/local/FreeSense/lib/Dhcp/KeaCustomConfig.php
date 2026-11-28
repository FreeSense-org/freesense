<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use FreeSense\Validation\InvalidField;

/**
 * The pinned "Custom Configuration" JSON, merged into the generated Kea section like array_merge_override_recursive(). Keys that
 * would hand the daemon new code, files or sockets are refused: hook libraries, sockets, databases, interfaces and loggers stay
 * owned by FreeSense.
 */
final class KeaCustomConfig {
	public const array OWNED = ['hooks-libraries', 'control-socket', 'control-sockets', 'lease-database', 'hosts-database', 'hosts-databases',
		'interfaces-config', 'loggers', 'server-id', 'dhcp-ddns', 'config-control', 'socket-name'];

	/** @return array<string,mixed> the decoded object (empty for an empty text) */
	public static function decode(string $text, string $field): array {
		if (trim($text) === '') {
			return [];
		}
		if (strlen($text) > Dhcp6Fields::MAX_CUSTOM) {
			throw new InvalidField($field, 'The custom configuration is too long.');
		}
		$value = json_decode($text, true, 32);
		if (!is_array($value) || array_is_list($value)) {
			throw new InvalidField($field, 'Custom configuration is not a well formed JSON object.');
		}
		self::refuseOwned($value, $field);
		return $value;
	}

	private static function refuseOwned(array $value, string $field): void {
		foreach ($value as $key => $member) {
			if (is_string($key) && in_array($key, self::OWNED, true)) {
				throw new InvalidField($field, "The custom configuration may not set \"$key\"; FreeSense owns it.");
			}
			if (is_array($member)) {
				self::refuseOwned($member, $field);
			}
		}
	}

	/** Recursive override merge: objects merge by key, lists and scalars replace. */
	public static function merge(array $base, array $override): array {
		foreach ($override as $key => $value) {
			if (is_array($value) && !array_is_list($value) && isset($base[$key]) && is_array($base[$key]) && !array_is_list($base[$key])) {
				$base[$key] = self::merge($base[$key], $value);
			} else {
				$base[$key] = $value;
			}
		}
		return $base;
	}
}
