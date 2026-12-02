<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Tui;

/*
 * Text measured in terminal columns, not bytes. Accented Latin letters take one column, combining marks none, East Asian
 * wide characters two. Clipping and wrapping never cut inside a character. Pure functions over UTF-8 text.
 */
final class TextWidth {
	/** First and last code point of the ranges that take two columns. */
	private const array WIDE = [[0x1100, 0x115F], [0x2E80, 0x303E], [0x3041, 0xA4CF], [0xAC00, 0xD7A3], [0xF900, 0xFAFF], [0xFE30, 0xFE6F],
		[0xFF00, 0xFF60], [0xFFE0, 0xFFE6], [0x1F300, 0x1F64F], [0x1F900, 0x1F9FF], [0x20000, 0x3FFFD]];

	/** The characters of a text; text that is not valid UTF-8 has each byte outside ASCII replaced by "?" first. @return list<string> */
	public static function chars(string $text): array {
		return preg_split('//u', self::valid($text), -1, PREG_SPLIT_NO_EMPTY) ?: [];
	}

	/** Columns one character takes: 0 for a combining mark, 2 for a wide character, else 1. */
	public static function charWidth(string $char): int {
		if (strlen($char) <= 1) {
			return $char === '' ? 0 : 1;
		}
		if (preg_match('/\A[\p{Mn}\p{Me}\x{200B}-\x{200F}\x{FE00}-\x{FE0F}]\z/u', $char) === 1) {
			return 0;
		}
		$code = self::codePoint($char);
		foreach (self::WIDE as [$first, $last]) {
			if ($code >= $first && $code <= $last) {
				return 2;
			}
		}
		return 1;
	}

	public static function width(string $text): int {
		$columns = 0;
		foreach (self::chars($text) as $char) {
			$columns += self::charWidth($char);
		}
		return $columns;
	}

	/**
	 * The text cut to at most $columns columns. A wide character that does not fit is left out whole. With $marker the
	 * cut text ends in it (and still fits): "Verbindungsstatus" -> "Verbindungs~".
	 */
	public static function clip(string $text, int $columns, string $marker = ''): string {
		if ($columns <= 0) {
			return '';
		}
		if (self::width($text) <= $columns) {
			return self::valid($text);
		}
		$room = max(0, $columns - self::width($marker));
		$out = '';
		$used = 0;
		foreach (self::chars($text) as $char) {
			$step = self::charWidth($char);
			if ($used + $step > $room) {
				break;
			}
			$out .= $char;
			$used += $step;
		}
		return $out . $marker;
	}

	/** The text padded with spaces on the right to $columns columns (not cut when it is wider). */
	public static function pad(string $text, int $columns): string {
		return self::valid($text) . str_repeat(' ', max(0, $columns - self::width($text)));
	}

	/**
	 * Lines of at most $columns columns, broken at spaces; a word wider than a line is cut. Line feeds in the text start a
	 * new line. @return list<string>
	 */
	public static function wrap(string $text, int $columns): array {
		$columns = max(1, $columns);
		$lines = [];
		foreach (explode("\n", $text) as $paragraph) {
			$line = '';
			$used = 0;
			foreach (explode(' ', $paragraph) as $index => $word) {
				$wordWidth = self::width($word);
				$gap = $index === 0 ? 0 : 1;
				if ($used + $gap + $wordWidth <= $columns) {
					$line .= str_repeat(' ', $gap) . $word;
					$used += $gap + $wordWidth;
					continue;
				}
				if ($line !== '') {
					$lines[] = $line;
				}
				$line = '';
				$used = 0;
				while (self::width($word) > $columns) {
					$piece = self::clip($word, $columns);
					if ($piece === '') {
						// A character wider than the whole line cannot be placed; drop it rather than loop.
						$word = (string)preg_replace('/\A./su', '', $word);
						continue;
					}
					$lines[] = $piece;
					$word = substr($word, strlen($piece));
				}
				$line = $word;
				$used = self::width($word);
			}
			$lines[] = $line;
		}
		return $lines;
	}

	private static function codePoint(string $char): int {
		$bytes = array_map('ord', str_split($char));
		return match (count($bytes)) {
			2 => (($bytes[0] & 0x1F) << 6) | ($bytes[1] & 0x3F),
			3 => (($bytes[0] & 0x0F) << 12) | (($bytes[1] & 0x3F) << 6) | ($bytes[2] & 0x3F),
			default => (($bytes[0] & 0x07) << 18) | (($bytes[1] & 0x3F) << 12) | (($bytes[2] & 0x3F) << 6) | ($bytes[3] & 0x3F),
		};
	}

	private static function valid(string $text): string {
		return preg_match('//u', $text) === 1 ? $text : (string)preg_replace('/[^\x00-\x7f]/', '?', $text);
	}
}
