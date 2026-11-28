<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Validation\InvalidField;

/** Apply a list-page operation to one known row without allowing replacement of any selector. */
final class OrderedMappingRows {
	public const array ACTIONS = ['enable','disable','move up','move down','remove'];

	public static function index(array $rows, string $id): int {
		$index = array_search($id, array_column($rows, 'id'), true);
		if ($index === false) throw new InvalidField('id', 'The selected mapping is unavailable.');
		return $index;
	}

	public static function manage(array &$rows, int $index, string $operation): void {
		switch ($operation) {
			case 'enable': case 'disable':
				$rows[$index]['enabled'] = $operation === 'enable';
				break;
			case 'remove':
				array_splice($rows, $index, 1);
				break;
			case 'move up': case 'move down':
				$next = $index + ($operation === 'move up' ? -1 : 1);
				if (!isset($rows[$next])) throw new InvalidField('operation', 'The mapping is already at this end of the list.');
				[$rows[$index], $rows[$next]] = [$rows[$next], $rows[$index]];
				break;
			default:
				throw new InvalidField('operation', 'Choose a mapping action.');
		}
	}
}
