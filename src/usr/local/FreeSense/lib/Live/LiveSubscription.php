<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Live;

use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;

/** The closed list of live message types and the client's subscribe request. A type needs its REST status read permission. */
final class LiveSubscription {
	public const array TYPES = ['interfaces', 'system'];
	/** Without a subscribe message a connection receives what it always did. */
	public const array DEFAULT = ['interfaces'];

	/** @return list<string>|null The requested types in closed-list order, or null when the message is not a valid subscribe request. */
	public static function parse(string $payload): ?array {
		if (strlen($payload) > 125) {
			return null;
		}
		try {
			$message = json_decode($payload, true, 4, JSON_THROW_ON_ERROR);
		} catch (\JsonException) {
			return null;
		}
		if (!is_array($message) || array_keys($message) !== ['subscribe'] || !is_array($message['subscribe'])
			|| !array_is_list($message['subscribe']) || count($message['subscribe']) > count(self::TYPES)
			|| count(array_unique($message['subscribe'], SORT_REGULAR)) !== count($message['subscribe'])) {
			return null;
		}
		foreach ($message['subscribe'] as $type) {
			if (!is_string($type) || !in_array($type, self::TYPES, true)) {
				return null;
			}
		}
		return array_values(array_intersect(self::TYPES, $message['subscribe']));
	}

	/** @return list<string> The types this identity may read. */
	public static function granted(?ApiIdentity $identity): array {
		if ($identity === null) {
			return [];
		}
		return array_values(array_filter(self::TYPES, static fn (string $type): bool => $identity->allows(match ($type) {
			'interfaces' => ApiPermission::Interfaces,
			'system' => ApiPermission::SystemStatus,
		})));
	}
}
