<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\WakeOnLan;

use DOMDocument;
use DomainException;
use FreeSense\Config\RecordList;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** The saved Wake-on-LAN devices (`wol/wolentry`: interface, mac, descr), kept sorted by description as in 1.2. */
final class WakeDevices {
	public const int MAXIMUM = 512;

	private static function list(): RecordList {
		return new RecordList('wol', 'wolentry', self::MAXIMUM);
	}

	/** @return array<string,string> assigned interface role => the operator's name for it */
	public static function interfaces(DOMDocument $document): array {
		$choices = [];
		foreach (InterfaceBinding::selectableBindings($document) as $role => $binding) {
			$description = trim($binding->field('descr') ?? '');
			$choices[$role] = $description !== '' ? $description : strtoupper($role);
		}
		return $choices;
	}

	/** Lower case, hyphenated notation turned into colons (1.2 accepted both). */
	public static function normalizeMac(string $mac): string {
		return strtolower(str_replace('-', ':', trim($mac)));
	}

	public static function requireMac(string $mac, string $field = 'mac'): string {
		$mac = self::normalizeMac($mac);
		if (!TextFormat::Mac->accepts($mac)) {
			throw new InvalidField($field, 'A valid MAC address must be specified.');
		}
		return $mac;
	}

	public static function requireInterface(DOMDocument $document, string $role, string $field = 'interface'): string {
		if (!isset(self::interfaces($document)[$role])) {
			throw new InvalidField($field, 'A valid interface must be specified.');
		}
		return $role;
	}

	public static function revision(DOMDocument $document): string {
		return self::list()->revision($document);
	}

	/** @return list<array{index:int,interface:string,mac:string,descr:string}> */
	public static function all(DOMDocument $document): array {
		$result = [];
		foreach (self::list()->rows($document) as $index => $row) {
			$result[] = ['index' => $index, 'interface' => trim($row['interface'] ?? ''), 'mac' => trim($row['mac'] ?? ''),
				'descr' => $row['descr'] ?? ''];
		}
		return $result;
	}

	public static function requireRevision(DOMDocument $document, string $revision): void {
		if (!hash_equals(self::revision($document), $revision)) {
			throw new DomainException('The saved Wake-on-LAN devices changed. Refresh before continuing.');
		}
	}

	/** Add (`$index` null) or change one device. */
	public static function save(DOMDocument $document, string $revision, ?int $index, string $interface, string $mac, string $descr): void {
		self::requireRevision($document, $revision);
		self::requireInterface($document, $interface);
		$mac = self::requireMac($mac);
		if (strlen($descr) > 255 || !TextFormat::PrintableLine->accepts($descr)) {
			throw new InvalidField('descr', 'Enter a description of up to 255 characters.');
		}
		foreach (self::all($document) as $row) {
			if ($row['index'] !== $index && $row['interface'] === $interface && self::normalizeMac($row['mac']) === $mac) {
				throw new InvalidField('mac', 'This interface and MAC address wake-on-LAN entry already exists.');
			}
		}
		$list = self::list();
		$record = $index === null ? $list->append($document)
			: ($list->elements($document)[$index] ?? throw new DomainException('The device no longer exists.'));
		RecordList::write($record, ['interface' => $interface, 'mac' => $mac, 'descr' => $descr]);
		self::sort($document);
	}

	public static function remove(DOMDocument $document, string $revision, int $index): void {
		self::requireRevision($document, $revision);
		self::list()->remove($document, $index);
	}

	private static function sort(DOMDocument $document): void {
		$elements = self::list()->elements($document);
		usort($elements, static fn($a, $b): int => strcmp(RecordList::fields($a)['descr'] ?? '', RecordList::fields($b)['descr'] ?? ''));
		foreach ($elements as $element) {
			$element->parentNode->appendChild($element);
		}
	}
}
