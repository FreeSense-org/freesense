<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use FreeSense\Validation\InvalidField;

/**
 * The text of the alias import page: one member per line, blank lines ignored, and an optional note after the member
 * (`192.0.2.7 ; mail server`, `192.0.2.7 # mail server` or `192.0.2.7 mail server`). Lines are cut at the first
 * separator, so a member is one word: an address, network, `first-last` range or host name.
 */
final class AliasImport {
	public const int MAX_LINES = AddressAliases::MAX_MEMBERS;
	public const int MAX_BYTES = 1048576;

	/** @return array{0: list<string>, 1: list<string>} members and the note of each */
	public static function parse(string $text): array {
		if (strlen($text) > self::MAX_BYTES || preg_match('//u', $text) !== 1) {
			throw new InvalidField('text', 'The list is too large or is not UTF-8 text.');
		}
		$members = $notes = [];
		foreach (preg_split('/\R/u', $text) as $line) {
			$line = trim($line);
			if ($line === '' || $line[0] === '#' || $line[0] === ';') {
				continue;
			}
			// A range may be typed with spaces around the dash: join it before the first separator is looked for.
			$line = preg_replace('/\A([0-9a-fA-F:.]+)\s+-\s+([0-9a-fA-F:.]+)/', '$1-$2', $line);
			[$member, $note] = array_pad(preg_split('/[\s;#,]+/', $line, 2), 2, '');
			if (count($members) >= self::MAX_LINES) {
				throw new InvalidField('text', 'Import at most ' . self::MAX_LINES . ' members at a time.');
			}
			$members[] = $member;
			$notes[] = trim($note, " \t;#,");
		}
		if ($members === []) {
			throw new InvalidField('text', 'The list has no members.');
		}
		return [$members, $notes];
	}
}
