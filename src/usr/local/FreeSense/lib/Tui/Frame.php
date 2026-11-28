<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Tui;

/* The FreeSense screen frame shared by the installer and the console: orange border, title bar, a side panel divider and a key-hint line. */
final class Frame {
	/** Draws the frame; the side panel occupies columns 1 to $side - 1 and the content starts at $side + 3. */
	public static function draw(Canvas $canvas, Theme $theme, int $side, string $section, string $right, string $hint): void {
		$cols = $canvas->width;
		$rows = $canvas->height;
		$g = $theme->glyphs();
		$orange = $theme->accent();
		$canvas->box(0, 0, $cols, $rows, $theme, $orange);
		$canvas->hline(1, 2, $cols - 2, $g['h'], $orange);
		$canvas->put(0, 2, $g['tee_l'], $orange);
		$canvas->put($cols - 1, 2, $g['tee_r'], $orange);
		$canvas->hline(1, $rows - 3, $cols - 2, $g['h'], $orange);
		$canvas->put(0, $rows - 3, $g['tee_l'], $orange);
		$canvas->put($cols - 1, $rows - 3, $g['tee_r'], $orange);
		$canvas->vline($side, 3, $rows - 6, $g['v'], $orange);
		$canvas->put($side, 2, $g['tee_t'], $orange);
		$canvas->put($side, $rows - 3, $g['tee_b'], $orange);
		$canvas->text(2, 1, ' FreeSense ', $theme->accentBold());
		$canvas->text(13, 1, ' /  ' . $section, $theme->dim());
		if ($right !== '') {
			$canvas->text($cols - 2 - strlen($right), 1, $right, $theme->dim());
		}
		$canvas->text(2, $rows - 2, strlen($hint) <= $cols - 4 ? $hint : substr($hint, 0, $cols - 5) . '~', $theme->dim());
	}
}
