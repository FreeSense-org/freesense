<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

use UnexpectedValueException;

/**
 * Reads the scripted output of `bectl list -H`: one tab separated row per boot environment with name, active flags
 * (N now, R at reboot, T next boot only), mountpoint, space and creation time. A sixth column, when bectl prints
 * one, is the nickname. Anything else is refused rather than guessed at.
 */
final readonly class BectlListParser {
	/** @return list<BootEnvironment> */
	public function parse(string $output): array {
		$rows = [];
		$names = [];
		foreach (preg_split('/\R/', $output) as $line) {
			if (trim($line) === '') {
				continue;
			}
			$fields = explode("\t", $line);
			if (count($fields) < 5 || count($fields) > 6 || !BootEnvironmentName::accepts($fields[0]) || isset($names[$fields[0]])
				|| preg_match('/\A(?:-|[NRT]+)\z/', $fields[1]) !== 1 || preg_match('/\A\P{C}*\z/u', strtr($line, "\t", ' ')) !== 1) {
				throw new UnexpectedValueException('The boot environment list has an unexpected row.');
			}
			$names[$fields[0]] = true;
			$nickname = ($fields[5] ?? '-') === '-' || ($fields[5] ?? '') === '' ? null : $fields[5];
			$rows[] = new BootEnvironment($fields[0], str_contains($fields[1], 'N'), str_contains($fields[1], 'R'), str_contains($fields[1], 'T'),
				$fields[2] === '-' || $fields[2] === '' ? null : $fields[2], $fields[3], $fields[4], $nickname);
		}
		return $rows;
	}
}
