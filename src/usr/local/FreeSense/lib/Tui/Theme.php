<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Tui;

/* Glyphs and colours. Serial lines and basic terminals get ASCII lines and the 16 ANSI colours. */
final readonly class Theme {
	public function __construct(public bool $unicode, public bool $color256) {}

	/** @param bool $video the terminal is the machine's own screen (a ttyv device), which can draw colours and line characters whatever TERM says */
	public static function detect(string $term, bool $forceAscii = false, bool $video = false): self {
		$basic = !$video && self::basic($term);
		return new self(!$forceAscii && !$basic, !$video && !$basic && !str_contains($term, 'linux'));
	}

	/** A terminal that cannot be trusted with line characters or anything beyond ASCII (TERM of a serial line, unless told otherwise). */
	public static function basic(string $term): bool {
		return in_array($term, ['', 'dumb', 'vt100', 'vt102', 'vt220', 'cons25', 'ansi', 'unknown'], true);
	}

	/** @return array<string, string> */
	public function glyphs(): array {
		return $this->unicode
			? ['h' => '─', 'v' => '│', 'tl' => '┌', 'tr' => '┐', 'bl' => '└', 'br' => '┘', 'tee_l' => '├', 'tee_r' => '┤', 'tee_t' => '┬', 'tee_b' => '┴',
				'done' => '+', 'now' => '>', 'todo' => '·', 'bar' => '█', 'bar_empty' => '░', 'cursor' => '█', 'up' => '^', 'down' => 'v']
			: ['h' => '-', 'v' => '|', 'tl' => '+', 'tr' => '+', 'bl' => '+', 'br' => '+', 'tee_l' => '+', 'tee_r' => '+', 'tee_t' => '+', 'tee_b' => '+',
				'done' => '*', 'now' => '>', 'todo' => '.', 'bar' => '#', 'bar_empty' => '-', 'cursor' => '_', 'up' => '^', 'down' => 'v'];
	}

	public function glyph(string $name): string {
		return $this->glyphs()[$name];
	}

	/** Orange on a 256-colour terminal; on a 16-colour console the brown slot, which the installer's loader.conf redefines as orange. */
	public function accent(): string { return $this->color256 ? '38;5;208' : '33'; }
	public function accentBold(): string { return $this->color256 ? '1;38;5;208' : '33'; }
	public function text(): string { return $this->color256 ? '38;5;255' : '37;1'; }
	public function dim(): string { return $this->color256 ? '38;5;245' : '37'; }
	public function ok(): string { return $this->color256 ? '38;5;78' : '32'; }
	public function bad(): string { return $this->color256 ? '1;38;5;203' : '31;1'; }
	public function selected(): string { return $this->color256 ? '30;48;5;208' : '30;43'; }
	public function field(): string { return $this->color256 ? '38;5;255;48;5;238' : '37;1;40'; }
}
