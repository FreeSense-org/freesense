<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

use Closure;
use FreeSense\Config\UsbKey;
use FreeSense\Tui\Canvas;
use FreeSense\Tui\Frame;
use FreeSense\Tui\Keyboard;
use FreeSense\Tui\Painter;
use FreeSense\Tui\TextWidth;
use FreeSense\Tui\Theme;
use RuntimeException;

/*
 * The appliance console as a full-screen application: the overview on the left, the actions on the right. It only draws and reads keys;
 * what an action does stays in the console script, which keeps its checks of the physical terminal.
 */
final class FullScreenConsole {
	public const int MINIMUM_COLUMNS = 80;
	public const int MINIMUM_ROWS = 24;
	private const int SIDE = 40;
	private const int REFRESH_SECONDS = 5;
	private const int MAXIMUM_INPUT = 256;

	/** @param Closure(string): void $write receives terminal output */
	public function __construct(private readonly Keyboard $keys, private readonly Closure $write, private readonly int $cols, private readonly int $rows,
		private readonly Theme $theme, private readonly ConsoleText $text = new ConsoleText()) {
		if ($cols < self::MINIMUM_COLUMNS || $rows < self::MINIMUM_ROWS) {
			throw new RuntimeException('The full-screen console needs a terminal of at least 80 by 24 characters.');
		}
	}

	/**
	 * Shows the overview and the action menu until the operator chooses something.
	 *
	 * @param array<string, mixed> $snapshot from ConsoleOverview::snapshot()
	 * @param array<int, bool> $available action number => usable on this appliance
	 * @param Closure(): array<string, mixed> $refresh gives a fresh snapshot; called when the operator presses R and every few seconds
	 * @return string an action number as text ("0" to "18"), or n, b, t, u
	 */
	public function menu(array $snapshot, array $available, Closure $refresh, string $notice = ''): string {
		$atKey = '1';
		$typed = '';
		while (true) {
			$items = $this->items($available, $snapshot);
			$keys = array_map('strval', array_keys($items));
			$found = array_search($atKey, $keys, true);
			$at = $found === false ? 1 : $found;
			$canvas = $this->frame($this->text->t('Up/Down move   0-18 go to   Enter select   N network   B boot   U USB key   R refresh'));
			$this->overview($canvas, $snapshot);
			$x = self::SIDE + 3;
			$w = $this->cols - $x - 3;
			$y = 4;
			$heading = $this->text->t('Actions');
			$canvas->text($x, $y, $heading, $this->theme->text() . ';1');
			$canvas->hline($x, $y + 1, TextWidth::width($heading) + 2, $this->theme->glyph('h'), $this->theme->accent());
			$y += 3;
			if (in_array(false, $available, true)) {
				$canvas->text($x + TextWidth::width($heading) + 3, 4, '* ' . $this->text->t('unavailable here'), $this->theme->dim());
			}
			$visible = max(3, $this->rows - 5 - $y - ($notice === '' ? 0 : 2));
			$first = max(0, min($at - intdiv($visible, 2), count($keys) - $visible));
			for ($i = 0; $i < min($visible, count($keys) - $first); $i++) {
				$key = $keys[$first + $i];
				$selected = $first + $i === $at;
				$unavailable = ctype_digit((string)$key) && !($available[(int)$key] ?? true);
				$style = $selected ? $this->theme->selected() : ($unavailable ? $this->theme->dim() : $this->theme->text());
				$canvas->fill($x, $y + $i, $w, 1, $selected ? $this->theme->selected() : '');
				$canvas->text($x, $y + $i, sprintf(' %2s  ', strtoupper($key)) . $this->text->display($items[$key]), $style, $w);
			}
			if ($first > 0) {
				$canvas->text($x + $w - 2, $y, $this->theme->glyph('up'), $this->theme->accent());
			}
			if ($first + $visible < count($keys)) {
				$canvas->text($x + $w - 2, $y + $visible - 1, $this->theme->glyph('down'), $this->theme->accent());
			}
			if ($notice !== '') {
				$canvas->text($x, $this->rows - 5, $this->clip($notice, $w), $this->theme->accentBold());
			}
			if ($typed !== '') {
				$goTo = $this->text->t('Go to') . ' ' . $typed . $this->theme->glyph('cursor');
				$canvas->text($this->cols - 2 - TextWidth::width($goTo), $this->rows - 2, $goTo, $this->theme->accentBold());
			}
			$this->flush($canvas);
			$key = $this->keys->poll(self::REFRESH_SECONDS);
			if ($key === null) {
				$snapshot = $refresh();
				continue;
			}
			$notice = '';
			if ($key === 'up') {
				$at = ($at + count($keys) - 1) % count($keys);
				$typed = '';
			} elseif ($key === 'down' || $key === 'tab') {
				$at = ($at + 1) % count($keys);
				$typed = '';
			} elseif ($key === 'home') {
				$at = 0;
			} elseif ($key === 'end') {
				$at = count($keys) - 1;
			} elseif ($key === 'enter') {
				return $keys[$at];
			} elseif ($key === 'esc' || $key === 'backspace') {
				$typed = '';
			} elseif (ctype_digit($key)) {
				$typed = strlen($typed) >= 2 || (int)($typed . $key) > 18 ? $key : $typed . $key;
				$target = array_search((string)(int)$typed, $keys, true);
				$at = $target === false ? $at : $target;
			} elseif (strtolower($key) === 'r') {
				$snapshot = $refresh();
			} elseif (in_array(strtolower($key), ['n', 'b'], true) || (in_array(strtolower($key), ['t', 'u'], true) && isset($items[strtolower($key)]))) {
				return strtolower($key);
			}
			$atKey = $keys[$at] ?? $atKey;
		}
	}

	/** @return array<string, string> key => label for the action list; the USB entry exists while a key is inserted */
	private function items(array $available, array $snapshot): array {
		$items = [];
		$usb = $snapshot['usb'] ?? null;
		if (is_array($usb)) {
			// First in the list, so a key that was just inserted is seen at once.
			$items['u'] = $this->text->t('USB key') . ' ' . $usb['disk'] . ($usb['state'] === 'ready' ? ': ' . $this->text->t('export or import settings') : ': ' . $this->text->t('not usable, see why'));
		}
		foreach (ConsoleDashboard::OPTIONS as $number => $label) {
			$items[(string)$number] = $this->text->t($label) . (($available[$number] ?? true) ? '' : ' *');
		}
		if ($snapshot['twoFactor'] ?? false) $items['t'] = $this->text->t('Two-factor: turn off for a user');
		$items['n'] = $this->text->t('Network details');
		$items['b'] = $this->text->t('Boot history');
		return $items;
	}

	/**
	 * A list to pick from, for questions that are not a menu action.
	 *
	 * @param array<string, string> $options key => label
	 */
	public function choose(string $title, array $options): ?string {
		$keys = array_map('strval', array_keys($options));
		if ($keys === []) {
			return null;
		}
		$at = 0;
		while (true) {
			$canvas = $this->frame($this->text->t('Up/Down move   Enter select   Esc cancel'));
			$this->overviewPlaceholder($canvas);
			$x = self::SIDE + 3;
			$w = $this->cols - $x - 3;
			$canvas->text($x, 4, $this->text->t('Choose'), $this->theme->text() . ';1');
			$y = 6 + $this->wrap($canvas, $x, 6, $w, $title, $this->theme->accentBold()) + 1;
			$visible = max(1, $this->rows - 5 - $y);
			$first = max(0, min($at - intdiv($visible, 2), count($keys) - $visible));
			for ($i = 0; $i < min($visible, count($keys) - $first); $i++) {
				$selected = $first + $i === $at;
				$canvas->fill($x, $y + $i, $w, 1, $selected ? $this->theme->selected() : '');
				$canvas->text($x, $y + $i, ' ' . $this->text->display($options[$keys[$first + $i]]), $selected ? $this->theme->selected() : $this->theme->text(), $w);
			}
			$this->flush($canvas);
			$key = $this->keys->read();
			if ($key === 'up') {
				$at = ($at + count($keys) - 1) % count($keys);
			} elseif ($key === 'down' || $key === 'tab') {
				$at = ($at + 1) % count($keys);
			} elseif ($key === 'enter') {
				return $keys[$at];
			} elseif ($key === 'esc') {
				return null;
			}
		}
	}

	private function wrap(Canvas $canvas, int $x, int $y, int $w, string $text, string $style): int {
		$lines = TextWidth::wrap($this->text->display($text), $w);
		foreach ($lines as $i => $line) {
			$canvas->text($x, $y + $i, $line, $style);
		}
		return count($lines);
	}

	/** A question with a text field. The prompt may have several lines; the last lines stay visible. */
	public function input(string $prompt, bool $hidden = false): ?string {
		/** @var list<string> the characters typed: the cursor and the editing count characters, not bytes */
		$chars = [];
		$cursor = 0;
		while (true) {
			$canvas = $this->frame($this->text->t('Enter accept   Esc cancel') . ($hidden ? '   ' . $this->text->t('the text is not shown') : ''));
			$x = self::SIDE + 3;
			$w = $this->cols - $x - 3;
			$canvas->text($x, 4, $hidden ? $this->text->t('Enter secret') : $this->text->t('Enter value'), $this->theme->text() . ';1');
			$lines = TextWidth::wrap($this->text->display($prompt), $w);
			$room = $this->rows - 5 - 8;
			$lines = array_slice($lines, -max(1, $room));
			foreach ($lines as $i => $line) {
				$canvas->text($x, 6 + $i, $line, $i === count($lines) - 1 ? $this->theme->accentBold() : $this->theme->dim());
			}
			$y = 6 + count($lines) + 1;
			$fieldWidth = min($w, 60);
			$canvas->fill($x, $y, $fieldWidth, 1, $this->theme->field());
			$shown = $hidden ? array_fill(0, count($chars), '*') : $chars;
			$start = max(0, $cursor - ($fieldWidth - 3));
			$canvas->text($x + 1, $y, implode('', array_slice($shown, $start)), $this->theme->field(), $fieldWidth - 2);
			$canvas->put($x + 1 + TextWidth::width(implode('', array_slice($shown, $start, $cursor - $start))), $y, $this->theme->glyph('cursor'), $this->theme->accent());
			$this->overviewPlaceholder($canvas);
			$this->flush($canvas);
			$key = $this->keys->read();
			if ($key === 'enter') {
				return implode('', $chars);
			} elseif ($key === 'esc') {
				return null;
			} elseif ($key === 'backspace' && $cursor > 0) {
				array_splice($chars, $cursor - 1, 1);
				$cursor--;
			} elseif ($key === 'delete' && $cursor < count($chars)) {
				array_splice($chars, $cursor, 1);
			} elseif ($key === 'left') {
				$cursor = max(0, $cursor - 1);
			} elseif ($key === 'right') {
				$cursor = min(count($chars), $cursor + 1);
			} elseif ($key === 'home') {
				$cursor = 0;
			} elseif ($key === 'end') {
				$cursor = count($chars);
			} elseif (preg_match('/\A.\z/su', $key) === 1 && strlen(implode('', $chars)) + strlen($key) <= self::MAXIMUM_INPUT) {
				// One typed character (Console::read hands over a whole UTF-8 character); the named keys are longer words.
				array_splice($chars, $cursor, 0, [$key]);
				$cursor++;
			}
		}
	}

	/** Shows the outcome of an action. Long text scrolls with the arrow keys. */
	public function show(string $text, string $title = ''): void {
		$x = self::SIDE + 3;
		$w = $this->cols - $x - 3;
		$title = $this->text->display($title === '' ? $this->text->t('Result') : $title);
		$lines = TextWidth::wrap($this->text->display($text), $w);
		$visible = $this->rows - 5 - 6;
		$top = 0;
		while (true) {
			$canvas = $this->frame(count($lines) > $visible ? $this->text->t('Up/Down scroll   Enter continue') : $this->text->t('Enter continue'));
			$canvas->text($x, 4, $title, $this->theme->text() . ';1');
			$canvas->hline($x, 5, TextWidth::width($title) + 2, $this->theme->glyph('h'), $this->theme->accent());
			foreach (array_slice($lines, $top, $visible) as $i => $line) {
				$canvas->text($x, 7 + $i, $line, $this->theme->text());
			}
			if ($top > 0) {
				$canvas->text($x + $w - 2, 7, $this->theme->glyph('up'), $this->theme->accent());
			}
			if ($top + $visible < count($lines)) {
				$canvas->text($x + $w - 2, 7 + $visible - 1, $this->theme->glyph('down'), $this->theme->accent());
			}
			$this->overviewPlaceholder($canvas);
			$this->flush($canvas);
			$key = $this->keys->read();
			if ($key === 'down') {
				$top = min(max(0, count($lines) - $visible), $top + 1);
			} elseif ($key === 'up') {
				$top = max(0, $top - 1);
			} elseif ($key === 'enter' || $key === 'esc') {
				return;
			}
		}
	}

	/** One progress line while a long action runs: drawn at once, without waiting for a key. */
	public function status(string $text, string $title): void {
		$x = self::SIDE + 3;
		$canvas = $this->frame($this->text->t('Please wait'));
		$canvas->text($x, 4, $this->text->display($title), $this->theme->text() . ';1');
		$this->wrap($canvas, $x, 7, $this->cols - $x - 3, $text, $this->theme->text());
		$this->overviewPlaceholder($canvas);
		$this->flush($canvas);
	}

	private function frame(string $hint): Canvas {
		$canvas = new Canvas($this->cols, $this->rows);
		Frame::draw($canvas, $this->theme, self::SIDE, $this->text->t('Appliance overview'), '', $hint);
		return $canvas;
	}

	/** While a question or result is shown the side panel keeps the brand, so the screen does not look empty. */
	private function overviewPlaceholder(Canvas $canvas): void {
		$canvas->text(2, 4, 'FreeSense', $this->theme->accentBold());
		$canvas->text(2, 5, str_repeat($this->theme->glyph('h'), 9), $this->theme->accent());
		$canvas->text(2, 6, $this->text->t('open firewall'), $this->theme->dim());
	}

	/** @param array<string, mixed> $snapshot */
	private function overview(Canvas $canvas, array $snapshot): void {
		$x = 2;
		$w = self::SIDE - 3;
		$y = 4;
		$t = $this->theme;
		$tx = $this->text;
		$labels = [$tx->t('Gateway'), $tx->t('Firewall'), $tx->t('USB key')];
		// The values start after the longest label of the panel (9 columns in English).
		$lw = min(14, max(9, 1 + max(...array_map(TextWidth::width(...), $labels))));
		$canvas->text($x, $y++, $this->clip((string)($snapshot['hostname'] ?? ''), $w), $t->accentBold());
		$canvas->text($x, $y++, $this->clip(($snapshot['firmware'] ?? '') . '   ' . $tx->t('Up:') . ' ' . ($snapshot['uptime'] ?? ''), $w), $t->dim());
		$administrator = $snapshot['administrator'] ?? 'set';
		$config = $tx->t('Config') . ' ' . $this->clip((string)($snapshot['configuration'] ?? ''), 12);
		$canvas->text($x, $y, $config, $t->text());
		$canvas->text($x + max(22, TextWidth::width($config) + 2), $y++, $tx->t('Admin') . ' ' . ($administrator === 'set' ? $t->glyph('done') : '!'), $administrator === 'set' ? $t->ok() : $t->bad());
		$y++;
		$canvas->text($x, $y, $labels[0], $t->dim());
		$canvas->text($x + $lw, $y++, $this->clip(implode('  ', $snapshot['gateways'] ?? []) ?: $tx->t('No default route'), $w - $lw), ($snapshot['gateways'] ?? []) === [] ? $t->bad() : $t->text());
		if (($snapshot['firewall'] ?? null) !== null) {
			$canvas->text($x, $y, $labels[1], $t->dim());
			foreach (TextWidth::wrap($tx->display((string)$snapshot['firewall']), $w - $lw) as $i => $line) {
				if ($i < 3) {
					$canvas->text($x + $lw, $y++, $line, $t->text());
				}
			}
		}
		if (($snapshot['fleet'] ?? null) !== null) {
			$canvas->text($x, $y++, $this->clip((string)$snapshot['fleet'], $w), $t->dim());
		}
		if (is_array($snapshot['usb'] ?? null)) {
			$usb = $snapshot['usb'];
			$canvas->text($x, $y, $labels[2], $t->dim());
			$canvas->text($x + $lw, $y++, $this->clip($usb['disk'] . ' ' . ($usb['state'] === 'ready'
				? (UsbKey::SUPPORTED[$usb['filesystem']] ?? '') : $tx->t('not usable')), $w - $lw), $usb['state'] === 'ready' ? $t->ok() : $t->bad());
		}
		$y++;
		$heading = $tx->t('Interfaces');
		$canvas->text($x, $y, $heading, $t->text() . ';1');
		$canvas->hline($x, $y + 1, TextWidth::width($heading), $t->glyph('h'), $t->accent());
		$y += 3;
		foreach ($snapshot['interfaces'] ?? [] as $device) {
			if ($y > $this->rows - 6) {
				$canvas->fill($x, $y - 1, $w, 1);
				$canvas->text($x, $y - 1, $tx->t('More in Network details (N)'), $t->dim());
				break;
			}
			$active = ($device['link'] ?? '') === 'active';
			$addresses = $device['addresses'] ?? [];
			$canvas->text($x, $y, sprintf('%-4.4s', $device['role'] ?? '-'), $t->accentBold());
			$canvas->text($x + 5, $y, $this->clip((string)($device['device'] ?? ''), 9), $t->text());
			$mark = $active ? $t->glyph('done') : '-';
			$canvas->text($x + 15, $y, $mark, $active ? $t->ok() : $t->dim());
			if ($this->rows < 30) {
				// Small screens: one line per interface with its first address.
				$canvas->text($x + 17, $y++, $this->clip((string)($addresses[0] ?? $tx->t('no address')), $w - 17), $addresses === [] ? $t->dim() : $t->text());
				continue;
			}
			$canvas->text($x + 17, $y++, $this->clip($tx->t((string)($device['link'] ?? '')), $w - 17), $active ? $t->ok() : $t->dim());
			foreach (array_slice($addresses === [] ? [$tx->t('Unassigned')] : $addresses, 0, 2) as $address) {
				if ($y <= $this->rows - 6) {
					$canvas->text($x + 5, $y++, $this->clip((string)$address, $w - 5), $t->dim());
				}
			}
		}
	}

	private function clip(string $text, int $width): string {
		return TextWidth::clip($this->text->display($text), $width, '~');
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
