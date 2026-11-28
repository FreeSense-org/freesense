<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

/* The few things the guided installer needs from a terminal, so the wizard can run on a console, a serial line or a script. */
interface GuidedTerminal {
	/** Announces the steps of a run and facts about the machine ("Firmware" => "UEFI") for a side panel. A plain terminal ignores the facts. */
	public function begin(array $titles, array $info = []): void;

	/** Moves to step $index (0-based) of the titles given to begin(). */
	public function step(int $index): void;

	/** Shows install progress: $done of $total steps finished, $label is the one now running. */
	public function progress(int $done, int $total, string $label): void;

	public function say(string $text): void;

	/** @return ?string the answer, the default for an empty line, or null when the user typed "back". Throws when input ends. */
	public function ask(string $prompt, ?string $default = null): ?string;

	/** @return ?string the answer without echo, or null for "back" */
	public function askHidden(string $prompt): ?string;

	/**
	 * @param array<string, string> $options key => label, shown in order
	 * @return ?string the chosen key, the default for an empty line, or null for "back"
	 */
	public function choose(string $title, array $options, ?string $default = null): ?string;
}
