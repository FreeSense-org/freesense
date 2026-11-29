<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Config\JsonInput;
use InvalidArgumentException;
use stdClass;

/* One bounded rule-list format for CLI, uploaded files and JSON requests. */
final class RuleListJson {
	public const int MAX_BYTES = 1048576;

	public static function decode(string $json): array {
		return self::records(JsonInput::decode($json, self::MAX_BYTES));
	}

	public static function records(mixed $value): array {
		if (!is_array($value)) {
			throw new InvalidArgumentException('Expected a UTF-8 JSON array of rule objects.');
		}
		PolicyPreview::validateList($value);
		$rules = [];
		foreach ($value as $item) {
			if (!$item instanceof stdClass) {
				throw new InvalidArgumentException('Expected a UTF-8 JSON array of rule objects.');
			}
			$fields = get_object_vars($item);
			foreach ($fields as $name => $field) {
				if (is_object($field) || (is_array($field) && !in_array($name, ['icmp_types', 'interfaces'], true))) {
					throw new InvalidArgumentException('Unexpected nested firewall rule field.');
				}
			}
			$rules[] = $fields;
		}
		return $rules;
	}
}
