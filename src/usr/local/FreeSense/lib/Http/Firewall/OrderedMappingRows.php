<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Validation\InvalidField;

/** Apply a list-page operation to known rows without allowing replacement of any selector. */
final class OrderedMappingRows {
	public const array ACTIONS = ['enable','disable','move up','move down','remove'];
	public const array BULK = ['enable', 'disable', 'toggle', 'remove'];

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

	/** One change to every selected row. @param list<string> $ids */
	public static function bulk(array &$rows, array $ids, string $operation): void {
		if (array_diff($ids, array_column($rows, 'id'))) throw new InvalidField('ids', 'A selected mapping is unavailable.');
		$selected = array_fill_keys($ids, true);
		foreach ($rows as $index => $row) {
			if (!isset($selected[$row['id']])) continue;
			if ($operation === 'remove') unset($rows[$index]);
			else $rows[$index]['enabled'] = match ($operation) { 'enable' => true, 'disable' => false, default => !$row['enabled'] };
		}
		$rows = array_values($rows);
	}

	/** The command fields of a bulk change. */
	public static function bulkFields(int $max): array {
		return ['ids' => ['type' => 'list', 'required' => true, 'label' => 'Mappings', 'minItems' => 1, 'maxItems' => $max, 'unique' => true,
			'items' => ['type' => 'string', 'format' => 'identifier128', 'maxBytes' => 32]],
			'operation' => ['type' => 'enum', 'required' => true, 'choices' => self::BULK, 'label' => 'Mapping action']];
	}

	/** Interface choices of a mapping editor: the assigned interfaces, the WAN first. */
	public static function interfaces(?\DOMDocument $doc): array {
		$roles = $doc === null ? ['wan'] : array_values(array_unique(['wan', ...array_keys(\FreeSense\Network\Interfaces\InterfaceBinding::selectableBindings($doc))]));
		return [$roles, array_combine($roles, array_map(strtoupper(...), $roles))];
	}
}
