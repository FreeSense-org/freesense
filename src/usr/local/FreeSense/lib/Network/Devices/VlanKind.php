<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use DOMDocument;
use FreeSense\Validation\InvalidField;

/** Interfaces > VLANs: `vlans/vlan` entries with if, tag_type, tag, pcp, descr and vlanif (`<parent>.<tag>`). */
final readonly class VlanKind implements DeviceKind {
	public const array TAG_TYPES = ['ctag' => 'C-Tag (0x8100)', 'stag' => 'S-Tag (0x88A8)'];

	public function key(): string {
		return 'vlan';
	}

	public function path(): array {
		return ['vlans', 'vlan'];
	}

	public static function device(array $record): string {
		$name = (string)($record['vlanif'] ?? '');
		return $name !== '' ? $name : ($record['if'] ?? '') . '.' . ($record['tag'] ?? '');
	}

	public function names(array $record): array {
		return [self::device($record)];
	}

	public function parents(array $record, DOMDocument $doc): array {
		return [(string)($record['if'] ?? '')];
	}

	public function label(string $name, array $record): string {
		$descr = (string)($record['descr'] ?? '');
		return 'VLAN ' . ($record['tag'] ?? '?') . ' on ' . ($record['if'] ?? '?') . ($descr === '' ? '' : " ($descr)");
	}

	public static function proto(string $tagType): string {
		return $tagType === 'stag' ? '802.1ad' : '802.1q';
	}

	public static function tag(array $values, string $field = 'tag'): string {
		return DeviceFields::integer($values, $field, 1, 4094, 'The VLAN tag must be an integer between 1 and 4094.');
	}

	public function record(array $values, ?array $previous, array $others, DOMDocument $doc, array $observed): array {
		$parent = DeviceFields::choice($values, 'if', DeviceFields::ethernetPorts($doc, $observed), 'Interface supplied as parent is invalid.');
		$type = DeviceFields::choice($values, 'tag_type', array_keys(self::TAG_TYPES), 'The selected VLAN Tag Type is invalid.');
		$tag = self::tag($values);
		$pcp = DeviceFields::integer($values, 'pcp', 0, 7, 'The VLAN Priority must be an integer between 0 and 7.', true);
		$name = "$parent.$tag";
		if (strlen($name) > DeviceFields::NAME_MAX) {
			throw new InvalidField('tag', "The interface name $name is longer than " . DeviceFields::NAME_MAX . ' characters.');
		}
		foreach ($others as $other) {
			if (($other['if'] ?? '') === $parent && ($other['tag'] ?? '') === $tag) {
				throw new InvalidField('tag', "A VLAN with the tag $tag is already defined on this interface.");
			}
		}
		foreach (DeviceCatalog::records($doc, new QinqKind()) as $qinq) {
			if (($qinq['if'] ?? '') === $parent && ($qinq['tag'] ?? '') === $tag) {
				throw new InvalidField('tag', "A QinQ VLAN exists on $parent with this tag. Please remove it to use this tag for a normal VLAN.");
			}
		}
		return ['if' => $parent, 'tag_type' => $type, 'tag' => $tag, 'pcp' => $pcp,
			'descr' => DeviceFields::text($values, 'descr'), 'vlanif' => $name];
	}

	public function titles(): array {
		return ['VLAN Interfaces', 'VLAN'];
	}

	public function schemaFields(?DOMDocument $doc = null): array {
		return ['if' => DeviceFields::line('Parent Interface', 15), 'tag_type' => DeviceFields::options('VLAN Tag Type', self::TAG_TYPES),
			'tag' => DeviceFields::line('VLAN Tag', 4), 'pcp' => DeviceFields::line('VLAN Priority', 1), 'descr' => DeviceFields::description()];
	}

	public function choices(?array $previous, DOMDocument $doc, array $observed): array {
		return ['if' => DeviceFields::portChoices(DeviceFields::ethernetPorts($doc, $observed), $doc, $observed),
			'tag_type' => DeviceFields::pairs(self::TAG_TYPES)];
	}

	public function values(?array $record): array {
		return ['if' => $record['if'] ?? '', 'tag_type' => ($record['tag_type'] ?? '') ?: 'ctag', 'tag' => $record['tag'] ?? '',
			'pcp' => $record['pcp'] ?? '', 'descr' => $record['descr'] ?? ''];
	}

	public function columns(): array {
		return ['Interface', 'VLAN tag', 'Priority', 'Description'];
	}

	public function cells(array $record, DOMDocument $doc): array {
		return [$record['if'] ?? '', $record['tag'] ?? '', $record['pcp'] ?? '', $record['descr'] ?? ''];
	}

	public function units(array $record, DOMDocument $doc, array $observed): array {
		$name = self::device($record);
		$parent = (string)($record['if'] ?? '');
		$create = ['vlan', 'create', 'vlan', (string)($record['tag'] ?? ''), 'vlandev', $parent,
			'vlanproto', self::proto((string)($record['tag_type'] ?? ''))];
		if (($record['pcp'] ?? '') !== '' && $record['pcp'] !== '0') {
			array_push($create, 'vlanpcp', (string)$record['pcp']);
		}
		return [new DeviceUnit($name, [$parent], [
			DeviceUnit::ifconfig($parent, 'up'),
			DeviceUnit::ifconfig(...[...$create, 'name', $name]),
			DeviceUnit::ifconfig($name, 'up'),
		])];
	}
}
