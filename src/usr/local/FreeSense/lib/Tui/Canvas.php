<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Tui;

/* A grid of styled cells. Drawing is clipped to the grid, so callers never have to measure twice. */
final class Canvas {
	/** @var list<list<string>> */
	private array $chars;
	/** @var list<list<string>> */
	private array $styles;

	public function __construct(public readonly int $width, public readonly int $height) {
		$this->chars = array_fill(0, $height, array_fill(0, $width, ' '));
		$this->styles = array_fill(0, $height, array_fill(0, $width, ''));
	}

	public function put(int $x, int $y, string $char, string $style = ''): void {
		if ($x >= 0 && $y >= 0 && $x < $this->width && $y < $this->height) {
			$this->chars[$y][$x] = $char;
			$this->styles[$y][$x] = $style;
		}
	}

	/**
	 * Writes text and returns how many cells it used. Stops at $limit cells. Cells are display columns: a combining mark joins
	 * the cell before it, a wide character takes two cells (the second stays empty), and a character that does not fit is left out.
	 */
	public function text(int $x, int $y, string $text, string $style = '', ?int $limit = null): int {
		$used = 0;
		$last = null;
		foreach (TextWidth::chars($text) as $char) {
			$step = TextWidth::charWidth($char);
			if ($step === 0) {
				if ($last !== null && $last >= 0 && $last < $this->width && $y >= 0 && $y < $this->height) {
					$this->chars[$y][$last] .= $char;
				}
				continue;
			}
			if ($limit !== null && $used + $step > $limit) {
				break;
			}
			$this->put($x + $used, $y, $char, $style);
			$last = $x + $used;
			for ($extra = 1; $extra < $step; $extra++) {
				$this->put($x + $used + $extra, $y, '', $style);
			}
			$used += $step;
		}
		return $used;
	}

	public function fill(int $x, int $y, int $w, int $h, string $style = '', string $char = ' '): void {
		for ($row = $y; $row < $y + $h; $row++) {
			for ($col = $x; $col < $x + $w; $col++) {
				$this->put($col, $row, $char, $style);
			}
		}
	}

	public function hline(int $x, int $y, int $length, string $char, string $style = ''): void {
		for ($i = 0; $i < $length; $i++) {
			$this->put($x + $i, $y, $char, $style);
		}
	}

	public function vline(int $x, int $y, int $length, string $char, string $style = ''): void {
		for ($i = 0; $i < $length; $i++) {
			$this->put($x, $y + $i, $char, $style);
		}
	}

	public function box(int $x, int $y, int $w, int $h, Theme $theme, string $style): void {
		$g = $theme->glyphs();
		$this->hline($x + 1, $y, $w - 2, $g['h'], $style);
		$this->hline($x + 1, $y + $h - 1, $w - 2, $g['h'], $style);
		$this->vline($x, $y + 1, $h - 2, $g['v'], $style);
		$this->vline($x + $w - 1, $y + 1, $h - 2, $g['v'], $style);
		$this->put($x, $y, $g['tl'], $style);
		$this->put($x + $w - 1, $y, $g['tr'], $style);
		$this->put($x, $y + $h - 1, $g['bl'], $style);
		$this->put($x + $w - 1, $y + $h - 1, $g['br'], $style);
	}

	public function rowText(int $y): string {
		return rtrim(implode('', $this->chars[$y] ?? []));
	}

	public function toText(): string {
		$rows = [];
		for ($y = 0; $y < $this->height; $y++) {
			$rows[] = $this->rowText($y);
		}
		return implode("\n", $rows);
	}

	/** @return list<string> every row as terminal text: colour changes, characters, then a colour reset */
	public function ansiRows(): array {
		$rows = [];
		for ($y = 0; $y < $this->height; $y++) {
			$row = '';
			$current = null;
			for ($x = 0; $x < $this->width; $x++) {
				$style = $this->styles[$y][$x];
				if ($style !== $current) {
					$row .= "\e[0" . ($style === '' ? '' : ";$style") . 'm';
					$current = $style;
				}
				$row .= $this->chars[$y][$x];
			}
			$rows[] = $row . "\e[0m";
		}
		return $rows;
	}

	/** The whole frame as terminal output: home the cursor and paint every row. */
	public function toAnsi(): string {
		// Autowrap off: painting the last cell of the last row must not scroll the screen.
		$out = "\e[?25l\e[?7l";
		foreach ($this->ansiRows() as $y => $row) {
			$out .= "\e[" . ($y + 1) . ';1H' . $row;
		}
		return $out;
	}
}
