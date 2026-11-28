<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use Closure;
use FreeSense\Tui\Canvas;
use FreeSense\Tui\Frame;
use FreeSense\Tui\Keyboard;
use FreeSense\Tui\Painter;
use FreeSense\Tui\Theme;
use RuntimeException;

/*
 * The installer as a full-screen application: an orange frame around the whole screen, a side panel with the steps and facts about
 * the machine, and the current question on the right. Install progress is a bar, never raw command output.
 */
final class FullScreenTerminal implements GuidedTerminal {
	public const int MINIMUM_COLUMNS = 80;
	public const int MINIMUM_ROWS = 24;
	private const int SIDE = 30;
	private const int MAXIMUM_INPUT = 256;

	/** @var list<string> */
	private array $titles = [];
	/** @var array<string, string> */
	private array $info = [];
	/** @var list<string> */
	private array $body = [];
	private int $step = -1;
	private string $heading = '';

	/** @param Closure(string): void $write receives terminal output */
	public function __construct(private readonly Keyboard $keys, private readonly Closure $write, private readonly int $cols, private readonly int $rows,
		private readonly Theme $theme) {
		if ($cols < self::MINIMUM_COLUMNS || $rows < self::MINIMUM_ROWS) {
			throw new RuntimeException('The full-screen installer needs a terminal of at least ' . self::MINIMUM_COLUMNS . ' by ' . self::MINIMUM_ROWS . ' characters.');
		}
	}

	public function begin(array $titles, array $info = []): void {
		$this->titles = array_values($titles);
		$this->info = $info;
		$this->step = -1;
		$this->body = [];
	}

	public function step(int $index): void {
		$this->step = $index;
		$this->heading = $this->titles[$index] ?? '';
		$this->body = [];
	}

	public function say(string $text): void {
		foreach (explode("\n", $text) as $line) {
			$this->body[] = $line;
		}
	}

	public function progress(int $done, int $total, string $label): void {
		$this->step = count($this->titles);
		$this->heading = 'Installing FreeSense';
		$canvas = $this->frame('Please wait. Command output is kept in the installer log.');
		[$x, $y, $w] = $this->content($canvas);
		$total = max(1, $total);
		$done = min($done, $total);
		$barWidth = max(10, $w - 8);
		$filled = (int)floor($barWidth * $done / $total);
		$g = $this->theme->glyphs();
		$canvas->text($x, $y, $this->clip($label, $w), $this->theme->text());
		$canvas->text($x, $y + 2, str_repeat($g['bar'], $filled), $this->theme->accent());
		$canvas->text($x + $filled, $y + 2, str_repeat($g['bar_empty'], $barWidth - $filled), $this->theme->dim());
		$canvas->text($x + $barWidth + 1, $y + 2, sprintf('%3d%%', (int)floor(100 * $done / $total)), $this->theme->accentBold());
		$canvas->text($x, $y + 4, "Step $done of $total", $this->theme->dim());
		$this->flush($canvas);
	}

	public function ask(string $prompt, ?string $default = null): ?string {
		return $this->edit($prompt, $default ?? '', false);
	}

	public function askHidden(string $prompt): ?string {
		return $this->edit($prompt, '', true);
	}

	public function choose(string $title, array $options, ?string $default = null): ?string {
		$keys = array_keys($options);
		if ($keys === []) {
			return null;
		}
		$at = $default !== null && ($found = array_search($default, $keys, true)) !== false ? (int)$found : 0;
		while (true) {
			$canvas = $this->frame('Up/Down move   1-9 jump   Enter select   Esc back');
			[$x, $y, $w, $h] = $this->content($canvas);
			$y = $this->drawBody($canvas, $x, $y, $w, $h, 2 + min(count($keys), 4));
			$y += $this->wrapped($canvas, $x, $y, $w, $title, $this->theme->accentBold()) + 1;
			$visible = max(1, $this->contentBottom() - $y + 1);
			$first = max(0, min($at - intdiv($visible, 2), count($keys) - $visible));
			for ($i = 0; $i < min($visible, count($keys) - $first); $i++) {
				$index = $first + $i;
				$selected = $index === $at;
				$line = sprintf(' %2d  %s%s ', $index + 1, $options[$keys[$index]], $keys[$index] === $default ? '  (default)' : '');
				$canvas->fill($x, $y + $i, $w, 1, $selected ? $this->theme->selected() : '');
				$canvas->text($x, $y + $i, $this->clip($line, $w), $selected ? $this->theme->selected() : $this->theme->text());
			}
			if ($first > 0) {
				$canvas->text($x + $w - 2, $y, $this->theme->glyph('up'), $this->theme->accent());
			}
			if ($first + $visible < count($keys)) {
				$canvas->text($x + $w - 2, $y + $visible - 1, $this->theme->glyph('down'), $this->theme->accent());
			}
			$this->flush($canvas);
			$key = $this->keys->read();
			if ($key === 'up' || $key === 'left') {
				$at = ($at + count($keys) - 1) % count($keys);
			} elseif ($key === 'down' || $key === 'right' || $key === 'tab') {
				$at = ($at + 1) % count($keys);
			} elseif ($key === 'home') {
				$at = 0;
			} elseif ($key === 'end') {
				$at = count($keys) - 1;
			} elseif (ctype_digit($key) && $key !== '0' && (int)$key <= count($keys)) {
				$at = (int)$key - 1;
			} elseif ($key === 'enter') {
				return $keys[$at];
			} elseif ($key === 'esc') {
				return null;
			}
		}
	}

	private function edit(string $prompt, string $text, bool $hidden): ?string {
		$cursor = strlen($text);
		while (true) {
			$canvas = $this->frame('Enter accept   Esc back   ' . ($hidden ? 'the password is not shown' : 'edit the text above'));
			[$x, $y, $w, $h] = $this->content($canvas);
			$y = $this->drawBody($canvas, $x, $y, $w, $h, 3);
			$y += $this->wrapped($canvas, $x, $y, $w, $prompt, $this->theme->accentBold()) + 1;
			$fieldWidth = min($w, 60);
			$canvas->fill($x, $y, $fieldWidth, 1, $this->theme->field());
			$shown = $hidden ? str_repeat('*', strlen($text)) : $text;
			$start = max(0, $cursor - ($fieldWidth - 3));
			$visible = substr($shown, $start, $fieldWidth - 2);
			$canvas->text($x + 1, $y, $visible, $this->theme->field());
			$canvas->put($x + 1 + $cursor - $start, $y, $this->theme->glyph('cursor'), $this->theme->accent());
			$this->flush($canvas);
			$key = $this->keys->read();
			if ($key === 'enter') {
				return $text;
			} elseif ($key === 'esc') {
				return null;
			} elseif ($key === 'backspace' && $cursor > 0) {
				$text = substr($text, 0, $cursor - 1) . substr($text, $cursor);
				$cursor--;
			} elseif ($key === 'delete' && $cursor < strlen($text)) {
				$text = substr($text, 0, $cursor) . substr($text, $cursor + 1);
			} elseif ($key === 'left') {
				$cursor = max(0, $cursor - 1);
			} elseif ($key === 'right') {
				$cursor = min(strlen($text), $cursor + 1);
			} elseif ($key === 'home') {
				$cursor = 0;
			} elseif ($key === 'end') {
				$cursor = strlen($text);
			} elseif (strlen($key) === 1 && strlen($text) < self::MAXIMUM_INPUT) {
				$text = substr($text, 0, $cursor) . $key . substr($text, $cursor);
				$cursor++;
			}
		}
	}

	/** The frame: orange border, title bar, side panel and the key hints at the bottom. */
	private function frame(string $hint): Canvas {
		$canvas = new Canvas($this->cols, $this->rows);
		Frame::draw($canvas, $this->theme, self::SIDE, 'System installation',
			$this->titles !== [] && $this->step >= 0 ? 'Step ' . min($this->step + 1, count($this->titles)) . ' of ' . count($this->titles) : '', $hint);
		$this->sidePanel($canvas);
		return $canvas;
	}

	private function sidePanel(Canvas $canvas): void {
		$g = $this->theme->glyphs();
		$x = 2;
		$y = 4;
		$width = self::SIDE - 3;
		if ($this->rows >= 30) {
			$canvas->text($x, $y, 'FreeSense', $this->theme->accentBold());
			$canvas->text($x, $y + 1, str_repeat($g['h'], 9), $this->theme->accent());
			$canvas->text($x, $y + 2, 'open firewall', $this->theme->dim());
			$y += 4;
		}
		foreach ($this->titles as $index => $title) {
			if ($y > $this->rows - 5) {
				break;
			}
			if ($index < $this->step) {
				$canvas->text($x, $y, $g['done'] . ' ' . $this->clip($title, $width - 2), $this->theme->ok());
			} elseif ($index === $this->step) {
				$canvas->text($x, $y, $g['now'] . ' ' . $this->clip($title, $width - 2), $this->theme->accentBold());
			} else {
				$canvas->text($x, $y, $g['todo'] . ' ' . $this->clip($title, $width - 2), $this->theme->dim());
			}
			$y++;
		}
		$y++;
		foreach ($this->info as $name => $value) {
			if ($y > $this->rows - 4) {
				break;
			}
			$canvas->text($x, $y, $this->clip($name, 14), $this->theme->dim());
			$canvas->text($x + 14, $y, $this->clip($value, $width - 14), $this->theme->text());
			$y++;
		}
	}

	/** @return array{0: int, 1: int, 2: int, 3: int} left, top, width and height of the question area, with its heading drawn */
	private function content(Canvas $canvas): array {
		$x = self::SIDE + 3;
		$width = $this->cols - $x - 3;
		if ($this->heading !== '') {
			$canvas->text($x, 4, $this->clip($this->heading, $width), $this->theme->text() . ';1');
			$canvas->hline($x, 5, min($width, strlen($this->heading) + 2), $this->theme->glyph('h'), $this->theme->accent());
		}
		return [$x, 7, $width, $this->contentBottom() - 7 + 1];
	}

	private function contentBottom(): int {
		return $this->rows - 5;
	}

	/** Draws the explanatory lines of the step and returns the row where the question starts. */
	private function drawBody(Canvas $canvas, int $x, int $y, int $w, int $h, int $reserve): int {
		$lines = [];
		foreach ($this->body as $line) {
			foreach (explode("\n", wordwrap($line, $w, "\n", true)) as $wrapped) {
				$lines[] = $wrapped;
			}
		}
		// The question keeps the rows it needs; the text gets the rest and the newest lines win.
		$room = max(1, $h - $reserve - 1);
		$lines = array_slice($lines, -$room);
		foreach ($lines as $i => $line) {
			$canvas->text($x, $y + $i, $line, $this->theme->dim());
		}
		return $y + count($lines) + ($lines === [] ? 0 : 1);
	}

	/** Draws wrapped text and returns the number of rows used. */
	private function wrapped(Canvas $canvas, int $x, int $y, int $w, string $text, string $style): int {
		$lines = explode("
", wordwrap($text, $w, "
", true));
		foreach ($lines as $i => $line) {
			$canvas->text($x, $y + $i, $line, $style);
		}
		return count($lines);
	}

	private function clip(string $text, int $width): string {
		return strlen($text) <= $width ? $text : substr($text, 0, max(0, $width - 1)) . '~';
	}

	private ?Painter $painter = null;

	/** Forget what is on the screen, after a shell or another program drew over it. */
	public function invalidate(): void {
		$this->painter?->reset();
	}

	private function flush(Canvas $canvas): void {
		// A frame nobody will see (more keys are already waiting) is skipped.
		if ($this->keys->pending()) {
			return;
		}
		($this->write)(($this->painter ??= new Painter())->paint($canvas));
	}
}
