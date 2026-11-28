<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config;

use InvalidArgumentException;
use JsonException;
use stdClass;

/* Preserve the distinction between JSON arrays and objects and reject ambiguous duplicate keys at every level. */
final class JsonInput {
	public static function decode(string $json, int $maxBytes): mixed {
		if (strlen($json) > $maxBytes) {
			throw new InvalidArgumentException("JSON input must be at most $maxBytes bytes.");
		}
		try {
			$value = json_decode($json, false, 16, JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			throw new InvalidArgumentException('Expected valid UTF-8 JSON.');
		}
		$quoted = false;
		$count = 0;
		for ($index = 0, $size = strlen($json); $index < $size; ++$index) {
			$byte = $json[$index];
			if ($quoted && $byte === '\\') {
				++$index;
			} elseif ($byte === '"') {
				$quoted = !$quoted;
			} elseif (!$quoted && $byte === ':') {
				++$count;
			}
		}
		if ($count !== self::members($value)) {
			throw new InvalidArgumentException('Expected unique field names in each JSON object.');
		}
		return $value;
	}

	private static function members(mixed $value): int {
		if (!is_array($value) && !$value instanceof stdClass) {
			return 0;
		}
		$count = $value instanceof stdClass ? count(get_object_vars($value)) : 0;
		foreach ($value as $child) {
			$count += self::members($child);
		}
		return $count;
	}
}
