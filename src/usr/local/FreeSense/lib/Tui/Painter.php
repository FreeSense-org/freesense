<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Tui;

/* Sends only the rows that changed since the last frame, so a key press costs a few hundred bytes instead of a whole screen. */
final class Painter {
	/** @var list<string> */
	private array $last = [];

	public function paint(Canvas $canvas): string {
		$out = "\e[?25l\e[?7l";
		foreach ($canvas->ansiRows() as $y => $row) {
			if (($this->last[$y] ?? null) !== $row) {
				$out .= "\e[" . ($y + 1) . ';1H' . $row;
			}
		}
		$this->last = $canvas->ansiRows();
		return $out;
	}

	/** Forget what is on the screen, after something else drew on it (a shell) or it was cleared. */
	public function reset(): void {
		$this->last = [];
	}
}
