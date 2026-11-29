<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Validation\InvalidField;

/** Save and delete device entries: revision, validation, what moves with a renamed device and what keeps one in use. */
final class DeviceEditor {
	/** @return array{revision: string, id: ?string} */
	public static function save(DOMDocument $doc, DeviceKind $kind, string $revision, ?string $id, array $values, array $observed): array {
		self::requireRevision($doc, $revision);
		$records = DeviceCatalog::records($doc, $kind);
		$index = $id === null ? null : self::index($records, $id);
		$previous = $index === null ? null : $records[$index];
		$others = $records;
		if ($index !== null) {
			unset($others[$index]);
		}
		$record = $kind->record($values, $previous, array_values($others), $doc, $observed);
		if ($previous !== null) {
			self::rename($doc, $kind, $previous, $record);
		}
		DeviceCatalog::put($doc, $kind, $index, $record);
		return ['revision' => DeviceCatalog::revision($doc), 'id' => (string)($index ?? count($records))];
	}

	/** @return array{revision: string, id: ?string} */
	public static function remove(DOMDocument $doc, DeviceKind $kind, string $revision, string $id): array {
		self::requireRevision($doc, $revision);
		$records = DeviceCatalog::records($doc, $kind);
		$index = self::index($records, $id);
		$names = $kind->names($records[$index]);
		$uses = [];
		foreach ($names as $name) {
			array_push($uses, ...DeviceCatalog::usage($doc, $name, $names));
		}
		if ($uses !== []) {
			throw new InvalidField('id', 'This ' . $kind->titles()[1] . ' cannot be deleted because it is used by '
				. implode(', ', array_unique($uses)) . '.');
		}
		DeviceCatalog::put($doc, $kind, $index, null);
		return ['revision' => DeviceCatalog::revision($doc), 'id' => null];
	}

	/** The pinned rule: a VLAN tag is fixed while assigned; a changed parent carries the assignment to the new device. */
	private static function rename(DOMDocument $doc, DeviceKind $kind, array $previous, array $record): void {
		$old = $kind->names($previous)[0];
		$new = $kind->names($record)[0];
		if ($old === $new) {
			return;
		}
		$assigned = [];
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*/*[self::if or self::device]') as $node) {
			if (trim($node->textContent) === $old) {
				$assigned[] = $node;
			}
		}
		if ($assigned !== [] && ($previous['tag'] ?? '') !== ($record['tag'] ?? '')) {
			throw new InvalidField('tag', 'The VLAN tag cannot be changed while the interface is assigned.');
		}
		$built = array_filter(DeviceCatalog::usage($doc, $old, $kind->names($previous)), static fn(string $use): bool => !str_starts_with($use, 'interface '));
		if ($built !== []) {
			throw new InvalidField('if', "The device $old is used by " . implode(', ', $built) . '. Remove those first.');
		}
		foreach ($assigned as $node) {
			$node->textContent = $new;
		}
	}

	private static function index(array $records, string $id): int {
		if (preg_match('/\A(?:0|[1-9][0-9]{0,3})\z/', $id) !== 1 || !isset($records[(int)$id])) {
			throw new InvalidField('id', 'The selected entry is unavailable.');
		}
		return (int)$id;
	}

	private static function requireRevision(DOMDocument $doc, string $revision): void {
		if (!hash_equals(DeviceCatalog::revision($doc), $revision)) {
			throw new DomainException('The interface devices or assignments changed. Refresh before saving.');
		}
	}
}
