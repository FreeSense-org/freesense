<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use DOMDocument;
use FreeSense\Validation\InvalidField;

/**
 * Interfaces > QinQs: `qinqs/qinqentry` entries with if, tag_type, tag (first level), members (space separated second level
 * tags), autogroup, descr and vlanif. The outer device is `<parent>.<tag>`, each member `<parent>.<tag>.<member>`.
 */
final readonly class QinqKind implements DeviceKind {
	public const string GROUP = 'QinQ';

	public function key(): string {
		return 'qinq';
	}

	public function path(): array {
		return ['qinqs', 'qinqentry'];
	}

	/** @return list<string> */
	public static function members(array $record): array {
		return preg_split('/\s+/', trim((string)($record['members'] ?? '')), -1, PREG_SPLIT_NO_EMPTY) ?: [];
	}

	public function names(array $record): array {
		$outer = VlanKind::device($record);
		return [$outer, ...array_map(static fn(string $tag): string => "$outer.$tag", self::members($record))];
	}

	public function parents(array $record, DOMDocument $doc): array {
		return [(string)($record['if'] ?? '')];
	}

	public function label(string $name, array $record): string {
		$descr = (string)($record['descr'] ?? '');
		$parts = explode('.', $name);
		$member = $name === VlanKind::device($record) ? '' : ' member ' . end($parts);
		return 'QinQ ' . ($record['tag'] ?? '?') . $member . ' on ' . ($record['if'] ?? '?') . ($descr === '' ? '' : " ($descr)");
	}

	/**
	 * Member rows: single tags or ranges (`2-4` or `2:4`), as the pinned page accepted.
	 * @return list<string> unique tags in the order entered
	 */
	public static function expand(array $rows): array {
		$wrong = 'Tags can contain only numbers or a range (in format #-#) from 1 to 4094.';
		$tags = [];
		foreach ($rows as $row) {
			$row = trim((string)$row);
			if ($row === '') {
				continue;
			}
			if (preg_match('/\A([0-9]{1,4})(?:[-:]([0-9]{1,4}))?\z/', $row, $match) !== 1) {
				throw new InvalidField('members', $wrong);
			}
			$from = (int)$match[1];
			$to = isset($match[2]) ? (int)$match[2] : $from;
			if ($from < 1 || $to > 4094 || $from > $to) {
				throw new InvalidField('members', $wrong);
			}
			for ($tag = $from; $tag <= $to; $tag++) {
				$tags[$tag] = (string)$tag;
			}
		}
		if ($tags === []) {
			throw new InvalidField('members', 'At least one tag must be entered.');
		}
		return array_values($tags);
	}

	public function record(array $values, ?array $previous, array $others, DOMDocument $doc, array $observed): array {
		$type = DeviceFields::choice($values, 'tag_type', array_keys(VlanKind::TAG_TYPES), 'The selected VLAN Tag Type is invalid.');
		$tag = VlanKind::tag($values);
		$parent = DeviceFields::text($values, 'if');
		if ($previous !== null && ($previous['tag'] ?? '') !== $tag) {
			throw new InvalidField('tag', 'Modifying the first level tag of an existing entry is not allowed.');
		}
		if ($previous !== null && ($previous['if'] ?? '') !== $parent) {
			throw new InvalidField('if', 'Modifying the interface of an existing entry is not allowed.');
		}
		if ($previous === null) {
			if (!in_array($parent, DeviceFields::ethernetPorts($doc, $observed), true)) {
				throw new InvalidField('if', 'Interface supplied as parent is invalid.');
			}
			foreach ($others as $other) {
				if (($other['tag'] ?? '') === $tag && ($other['if'] ?? '') === $parent) {
					throw new InvalidField('tag', 'QinQ level already exists for this interface, edit it!');
				}
			}
			foreach (DeviceCatalog::records($doc, new VlanKind()) as $vlan) {
				if (($vlan['tag'] ?? '') === $tag && ($vlan['if'] ?? '') === $parent) {
					throw new InvalidField('tag', 'A normal VLAN exists with this tag please remove it to use this tag for QinQ first level.');
				}
			}
		}
		$members = self::expand((array)($values['members'] ?? []));
		$outer = "$parent.$tag";
		foreach ($members as $member) {
			if (strlen("$outer.$member") > DeviceFields::NAME_MAX) {
				throw new InvalidField('members', "The interface name $outer.$member is longer than " . DeviceFields::NAME_MAX . ' characters.');
			}
		}
		if ($previous !== null) {
			foreach (array_diff(self::members($previous), $members) as $removed) {
				$uses = DeviceCatalog::usage($doc, "$outer.$removed", [$outer]);
				if ($uses !== []) {
					throw new InvalidField('members', "The QinQ tag $removed cannot be deleted because it is used by " . implode(', ', $uses) . '.');
				}
			}
		}
		$record = ['if' => $parent, 'tag_type' => $type, 'tag' => $tag];
		if (($values['autogroup'] ?? false) === true) {
			$record['autogroup'] = '';
		}
		return $record + ['members' => implode(' ', $members), 'descr' => DeviceFields::text($values, 'descr'), 'vlanif' => $outer];
	}

	public function titles(): array {
		return ['QinQ Interfaces', 'QinQ'];
	}

	public function schemaFields(?DOMDocument $doc = null): array {
		return ['if' => DeviceFields::line('Parent interface', 15), 'tag_type' => DeviceFields::options('VLAN Tag Type', VlanKind::TAG_TYPES),
			'tag' => DeviceFields::line('First level tag', 4), 'autogroup' => DeviceFields::flag('Adds interface to QinQ interface groups'),
			'descr' => DeviceFields::description(),
			'members' => ['type' => 'list', 'required' => true, 'minItems' => 1, 'maxItems' => 256, 'label' => 'Tag(s) or ranges (2-3)',
				'items' => ['type' => 'string', 'format' => 'printableLine', 'maxBytes' => 9]]];
	}

	public function choices(?array $previous, DOMDocument $doc, array $observed): array {
		return (new VlanKind())->choices($previous, $doc, $observed);
	}

	public function values(?array $record): array {
		// Consecutive tags are shown as ranges, so a large member set stays editable.
		$ranges = [];
		$tags = array_map('intval', self::members($record ?? []));
		sort($tags);
		foreach ($tags as $tag) {
			$last = array_key_last($ranges);
			if ($last !== null && $ranges[$last][1] === $tag - 1) {
				$ranges[$last][1] = $tag;
			} else {
				$ranges[] = [$tag, $tag];
			}
		}
		return ['if' => $record['if'] ?? '', 'tag_type' => ($record['tag_type'] ?? '') ?: 'stag', 'tag' => $record['tag'] ?? '',
			'autogroup' => isset($record['autogroup']), 'descr' => $record['descr'] ?? '',
			'members' => $ranges === [] ? [''] : array_map(static fn(array $range): string => $range[0] === $range[1]
				? (string)$range[0] : "$range[0]-$range[1]", $ranges)];
	}

	public function columns(): array {
		return ['Interface', 'Tag', 'QinQ members', 'Description'];
	}

	public function cells(array $record, DOMDocument $doc): array {
		$members = self::members($record);
		$shown = implode(' ', array_slice($members, 0, 20)) . (count($members) > 20 ? ' ...' : '');
		return [$record['if'] ?? '', $record['tag'] ?? '', $shown, $record['descr'] ?? ''];
	}

	public function units(array $record, DOMDocument $doc, array $observed): array {
		$outer = VlanKind::device($record);
		$parent = (string)($record['if'] ?? '');
		$group = static fn(string $name): array => isset($record['autogroup']) ? [DeviceUnit::ifconfig($name, 'group', self::GROUP)] : [];
		// A physical parent must accept the stacked tags (promiscuous mode when it is not itself a VLAN).
		$extra = [...(str_contains($parent, '.') ? [] : [DeviceUnit::ifconfig($parent, 'promisc')]), ...$group($outer)];
		$units = [new DeviceUnit($outer, [$parent], [
			DeviceUnit::ifconfig($parent, 'up'),
			DeviceUnit::ifconfig('vlan', 'create', 'vlan', (string)($record['tag'] ?? ''), 'vlandev', $parent,
				'vlanproto', VlanKind::proto((string)($record['tag_type'] ?? '')), 'name', $outer),
			DeviceUnit::ifconfig($outer, 'up'),
		], $extra)];
		foreach (self::members($record) as $tag) {
			$name = "$outer.$tag";
			$units[] = new DeviceUnit($name, [$outer], [
				DeviceUnit::ifconfig('vlan', 'create', 'vlan', $tag, 'vlandev', $outer, 'name', $name),
				DeviceUnit::ifconfig($name, 'up'),
			], $group($name));
		}
		return $units;
	}
}
