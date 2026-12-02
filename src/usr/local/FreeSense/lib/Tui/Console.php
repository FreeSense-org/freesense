<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Tui;

use RuntimeException;

/* The real terminal: raw keys in, escape sequences out. Works on the video console and on a serial line. */
final class Console implements Keyboard {
	private const array SEQUENCES = ['[A' => 'up', '[B' => 'down', '[C' => 'right', '[D' => 'left', '[H' => 'home', '[F' => 'end', 'OA' => 'up', 'OB' => 'down',
		'OC' => 'right', 'OD' => 'left', 'OH' => 'home', 'OF' => 'end', '[1~' => 'home', '[4~' => 'end', '[3~' => 'delete', '[7~' => 'home', '[8~' => 'end'];

	private string $buffer = '';
	private ?string $saved = null;

	/** @param resource $in @param resource $out */
	public function __construct(private $in = STDIN, private $out = STDOUT) {}

	/** @return array{0: int, 1: int} columns and rows, or 80 by 24 when the terminal does not say */
	public function size(): array {
		$text = $this->stty(['size'], true);
		if (preg_match('/\A([0-9]+) ([0-9]+)/', $text, $m) === 1 && (int)$m[1] > 0 && (int)$m[2] > 0) {
			return [(int)$m[2], (int)$m[1]];
		}
		return [(int)(getenv('COLUMNS') ?: 80), (int)(getenv('LINES') ?: 24)];
	}

	public function enter(): void {
		$this->saved = trim($this->stty(['-g'], true));
		$this->stty(['-icanon', '-echo', '-isig', 'min', '1', 'time', '0']);
		stream_set_blocking($this->in, false);
		$this->write("\e[?25l\e[2J\e[H");
	}

	/** Puts the terminal back as it was and clears the screen, so nothing of the installer is left behind in the shell. */
	public function leave(): void {
		stream_set_blocking($this->in, true);
		if ($this->saved !== null) {
			$this->stty([$this->saved]);
			$this->saved = null;
		}
		$this->write("\e[0m\e[?7h\e[2J\e[H\e[?25h");
	}

	public function write(string $data): void {
		fwrite($this->out, $data);
		fflush($this->out);
	}

	public function read(): string {
		while (true) {
			$key = $this->next();
			if ($key !== null) {
				return $key;
			}
			if (!$this->fill()) {
				if (feof($this->in)) {
					throw new RuntimeException('The terminal closed.');
				}
				usleep(10000);
			}
		}
	}

	public function pending(): bool {
		return $this->buffer !== '' || $this->fill();
	}

	public function poll(float $seconds): ?string {
		$deadline = microtime(true) + $seconds;
		do {
			$key = $this->next();
			if ($key !== null) {
				return $key;
			}
			if (!$this->fill()) {
				if (feof($this->in)) {
					throw new RuntimeException('The terminal closed.');
				}
				usleep(10000);
			}
		} while (microtime(true) < $deadline);
		return null;
	}

	/** The next complete key from what has arrived. A lone Escape is held back briefly: it may be the start of an arrow key. */
	private function next(): ?string {
		if ($this->buffer === "\e") {
			$deadline = microtime(true) + 0.06;
			while ($this->buffer === "\e" && microtime(true) < $deadline) {
				if (!$this->fill()) {
					usleep(5000);
				}
			}
		}
		return $this->parse();
	}

	/** Reads whatever is waiting without blocking. The tty is shared with child programs, so blocking mode returns when the screen is left. */
	private function fill(): bool {
		$chunk = fread($this->in, 16);
		if ($chunk === false || $chunk === '') {
			return false;
		}
		$this->buffer .= $chunk;
		return true;
	}

	private function parse(): ?string {
		if ($this->buffer === '') {
			return null;
		}
		$first = $this->buffer[0];
		if ($first === "\e") {
			foreach (self::SEQUENCES as $sequence => $name) {
				if (str_starts_with(substr($this->buffer, 1), $sequence)) {
					$this->buffer = substr($this->buffer, 1 + strlen($sequence));
					return $name;
				}
			}
			if (strlen($this->buffer) > 1 && $this->buffer[1] === '[') {
				// An unknown sequence such as a function key: drop it up to its final letter. A sequence still arriving waits for its end.
				$rest = preg_replace('/\A\e\[[0-9;]*[A-Za-z~]/', '', $this->buffer, 1);
				if ($rest === null || $rest === $this->buffer) {
					return null;
				}
				$this->buffer = $rest;
				return $this->parse();
			}
			$this->buffer = substr($this->buffer, 1);
			return 'esc';
		}
		$lead = ord($first);
		if ($lead >= 0xC2 && $lead <= 0xF4) {
			// A typed letter such as ä arrives as 2 to 4 bytes and is one key. A sequence still arriving waits for its end.
			$length = $lead >= 0xF0 ? 4 : ($lead >= 0xE0 ? 3 : 2);
			if (strlen($this->buffer) < $length) {
				return null;
			}
			$char = substr($this->buffer, 0, $length);
			$this->buffer = substr($this->buffer, 1);
			if (preg_match('/\A[\p{L}\p{M}\p{N}\p{P}\p{S}]\z/u', $char) !== 1) {
				return $this->parse();
			}
			$this->buffer = substr($this->buffer, $length - 1);
			return $char;
		}
		$this->buffer = substr($this->buffer, 1);
		return match ($first) {
			"\r", "\n" => 'enter', "\t" => 'tab', "\x7f", "\x08" => 'backspace', "\x03" => 'esc',
			default => ord($first) >= 32 && ord($first) < 127 ? $first : $this->parse(),
		};
	}

	/** @param list<string> $args */
	private function stty(array $args, bool $capture = false): string {
		$descriptors = [0 => $this->in, 1 => $capture ? ['pipe', 'w'] : ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']];
		$process = @proc_open(['/bin/stty', ...$args], $descriptors, $pipes);
		if (!is_resource($process)) {
			return '';
		}
		$text = $capture ? (string)stream_get_contents($pipes[1]) : '';
		if ($capture) {
			fclose($pipes[1]);
		}
		proc_close($process);
		return $text;
	}
}
