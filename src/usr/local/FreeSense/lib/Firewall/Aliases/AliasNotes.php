<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use FreeSense\Validation\InvalidField;

/** The description of an alias and the note beside each of its members: what 1.2 keeps in `descr` and `detail`. */
final class AliasNotes {
	public const int MAX_BYTES = 255;

	/** The description as typed, trimmed; refused when it is too long or holds control characters. */
	public static function description(string $text): string {
		$text = trim($text);
		if (strlen($text) > self::MAX_BYTES || preg_match('/[\x00-\x1f\x7f]/', $text) === 1 || preg_match('//u', $text) !== 1) {
			throw new InvalidField('descr', 'A description is up to ' . self::MAX_BYTES . ' characters without control characters.');
		}
		return $text;
	}

	/**
	 * What is stored beside the members: only the parts that are in use, so an alias without notes keeps the record it
	 * always had.
	 *
	 * @param list<string> $notes one per member
	 * @return array{descr?: string, details?: list<string>}
	 */
	public static function of(string $descr, array $notes): array {
		return ($descr === '' ? [] : ['descr' => $descr]) + (array_any($notes, static fn(string $note): bool => $note !== '') ? ['details' => $notes] : []);
	}
}
