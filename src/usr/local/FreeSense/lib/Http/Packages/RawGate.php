<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Packages;

use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\PrivateFile;

/**
 * The shared gate for a package field that carries raw text for a privileged parser (a daemon configuration, a shell command, a pass-through
 * directive). A package declares such fields in its registration (`rawFields`); the grant is always `<pageGrant>-advanced`, one of
 * PrivilegeCatalog::STRONG, never implied by `page-all`, the administrator marker or the ordinary page grant.
 *
 * Three rules, all fail closed:
 * 1. Without the grant a save keeps the stored value of every raw field ({@see self::carry()}).
 * 2. The renderer emits raw content only while it is confirmed: a holder confirmed exactly that content on this appliance
 *    ({@see self::trusted()}). The record is a private file outside the configuration, so a backup, import, restore or replica carries the
 *    content but never the confirmation.
 * 3. A save keeps an existing confirmation only when a holder made it, or when content was only removed ({@see self::keep()}).
 *
 * A raw item is one string that names the field and its value, for example `rawConfig=<text>`; the package lists every item it stores.
 */
final readonly class RawGate {
	public function __construct(public string $grant, private string $path) {}

	/** The gate of a package: its trust file is `/var/db/freesense-<state>/raw-trust.json`. */
	public static function forPackage(string $grant, string $state): self {
		return new self($grant, '/var/db/freesense-' . $state . '/raw-trust.json');
	}

	/** The grant a registration with the given page grant uses. */
	public static function grantFor(string $pageGrant): string {
		return $pageGrant . '-advanced';
	}

	/** @param array<string,mixed> $values field => value; empty values are no content. @return list<string> */
	public static function scalarItems(array $values, array $fields, string $scope = ''): array {
		$items = [];
		foreach ($fields as $field) {
			$value = $values[$field] ?? '';
			if (is_array($value)) {
				$value = json_encode($value, JSON_THROW_ON_ERROR);
			}
			if (is_scalar($value) && (string)$value !== '' && $value !== false) {
				$items[] = ($scope === '' ? '' : $scope . '/') . $field . '=' . $value;
			}
		}
		return $items;
	}

	/**
	 * A submitted settings array as a caller without the grant may save it: every raw field has its stored value (or none).
	 * @param array<string,mixed> $submitted @param array<string,mixed> $stored @param list<string> $fields
	 * @return array<string,mixed>
	 */
	public static function carry(array $submitted, array $stored, array $fields): array {
		foreach ($fields as $field) {
			unset($submitted[$field]);
			if (array_key_exists($field, $stored)) {
				$submitted[$field] = $stored[$field];
			}
		}
		return $submitted;
	}

	public static function digest(array $items): string {
		$items = array_values($items);
		sort($items, SORT_STRING);
		return hash('sha256', json_encode($items, JSON_THROW_ON_ERROR));
	}

	/** Whether every item of `$after` is also an item of `$before` (content was only removed). */
	public static function onlyRemoved(array $before, array $after): bool {
		$pool = array_count_values($before);
		foreach ($after as $item) {
			if (($pool[$item] ?? 0) < 1) {
				return false;
			}
			--$pool[$item];
		}
		return true;
	}

	/** Whether the caller holds the strong grant; without an identity nobody does. */
	public function held(?ApiIdentity $identity): bool {
		return $identity?->holdsStrong($this->grant) === true;
	}

	/** The confirming user's name; refuses a caller without the grant. */
	public function requireHolder(?ApiIdentity $identity, string $message): string {
		if (!$this->held($identity)) {
			throw new PackageRefused($message);
		}
		return $identity->username;
	}

	/** @return ?array{digest:string,by:string,at:int} */
	private function record(): ?array {
		$text = is_file($this->path) && !is_link($this->path) ? @file_get_contents($this->path, false, null, 0, 4096) : false;
		$record = is_string($text) ? json_decode($text, true) : null;
		return is_array($record) && is_string($record['digest'] ?? null) && is_string($record['by'] ?? null) && is_int($record['at'] ?? null) ? $record : null;
	}

	/** True when there is no raw content, or the content is exactly what a holder confirmed. @param list<string> $items */
	public function trusted(array $items): bool {
		if ($items === []) {
			return true;
		}
		$record = $this->record();
		return $record !== null && hash_equals($record['digest'], self::digest($items));
	}

	public function confirmedBy(): ?string {
		return $this->record()['by'] ?? null;
	}

	/** @param list<string> $items */
	public function confirm(array $items, string $by): void {
		$directory = dirname($this->path);
		if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
			throw new \RuntimeException('Cannot create the package state directory.');
		}
		PrivateFile::replace($this->path, json_encode(['digest' => self::digest($items), 'by' => $by, 'at' => time()], JSON_THROW_ON_ERROR) . "\n");
	}

	/**
	 * After a save: keep the confirmation of the raw content only when the content was confirmed before it and either a holder made the change
	 * or nothing was added. A holder's save never confirms content that was waiting for confirmation (for example from an import).
	 * @param list<string> $before @param list<string> $after
	 */
	public function keep(array $before, array $after, bool $wasTrusted, ?ApiIdentity $identity): void {
		$sameBefore = array_values($before);
		$sameAfter = array_values($after);
		sort($sameBefore, SORT_STRING);
		sort($sameAfter, SORT_STRING);
		if (!$wasTrusted || $sameBefore === $sameAfter) {
			return;
		}
		$holder = $this->held($identity);
		if ($holder || self::onlyRemoved($before, $after)) {
			$this->confirm($after, $holder ? $identity->username : ($this->confirmedBy() ?? 'unknown'));
		}
	}

	/**
	 * The `advanced` block a page reports: the grant, whether the caller holds it, the gated fields, and whether content waits.
	 * @param list<string> $items @param list<string> $fields
	 * @return array{grant:string,held:bool,present:bool,confirmed:bool,confirmedBy:?string,fields:list<string>}
	 */
	public function status(array $items, ?ApiIdentity $identity, array $fields): array {
		return ['grant' => $this->grant, 'held' => $this->held($identity), 'present' => $items !== [], 'confirmed' => $this->trusted($items),
			'confirmedBy' => $this->confirmedBy(), 'fields' => $fields];
	}
}
