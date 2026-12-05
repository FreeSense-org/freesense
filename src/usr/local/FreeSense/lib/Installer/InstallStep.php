<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use InvalidArgumentException;

/*
 * One external command with a label for the progress display. Optional steps may fail without stopping the install.
 * A step may carry text for the command's standard input (the disk passphrase for geli): it is never part of line(), the log or the plan output.
 */
final readonly class InstallStep {
	/** @param list<string> $argv absolute-path-free command words, run without a shell */
	public function __construct(public string $label, public array $argv, public bool $optional = false, #[\SensitiveParameter] public ?string $input = null) {
		if ($argv === [] || $label === '') {
			throw new InvalidArgumentException('An install step needs a label and a command.');
		}
		foreach ($argv as $word) {
			if (!is_string($word) || str_contains($word, "\0")) {
				throw new InvalidArgumentException('Invalid install step word.');
			}
		}
	}

	/** The step as a shell line for rehearsals and logs only. The installer itself never uses a shell. */
	public function line(): string {
		return implode(' ', array_map(static fn(string $word): string => preg_match('/\A[A-Za-z0-9_@%+=:,.\/-]+\z/D', $word) === 1 ? $word : escapeshellarg($word), $this->argv));
	}
}
