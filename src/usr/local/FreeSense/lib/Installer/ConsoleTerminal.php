<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use RuntimeException;

/* Plain text on standard input and output: works on the screen, on a serial line and over SSH-less recovery consoles. */
final class ConsoleTerminal implements GuidedTerminal {
	private const int MAXIMUM_LINE = 256;

	/** @param resource $in @param resource $out */
	public function __construct(private $in = STDIN, private $out = STDOUT) {}

	/** @var list<string> */
	private array $titles = [];

	public function begin(array $titles, array $info = []): void {
		$this->titles = array_values($titles);
	}

	public function step(int $index): void {
		fwrite($this->out, "
" . ($index + 1) . ' of ' . count($this->titles) . '  /  ' . ($this->titles[$index] ?? '') . "
");
	}

	public function progress(int $done, int $total, string $label): void {
		fwrite($this->out, sprintf("[%d/%d] %s
", $done, $total, $label));
	}

	public function say(string $text): void {
		fwrite($this->out, $text . "\n");
	}

	public function ask(string $prompt, ?string $default = null): ?string {
		fwrite($this->out, $prompt . ($default !== null && $default !== '' ? " [$default]" : '') . ' > ');
		$line = $this->line();
		if ($line === 'back') {
			return null;
		}
		return $line === '' && $default !== null ? $default : $line;
	}

	public function askHidden(string $prompt): ?string {
		fwrite($this->out, $prompt . ' > ');
		$this->echo(false);
		try {
			$line = $this->line(true);
		} finally {
			$this->echo(true);
			fwrite($this->out, "\n");
		}
		return $line === 'back' ? null : $line;
	}

	public function choose(string $title, array $options, ?string $default = null): ?string {
		$keys = array_keys($options);
		while (true) {
			fwrite($this->out, "$title\n");
			foreach ($keys as $n => $key) {
				fwrite($this->out, sprintf("  %d  %s%s\n", $n + 1, $options[$key], $key === $default ? '  (default)' : ''));
			}
			fwrite($this->out, 'Choice' . ($default !== null ? ' [' . (array_search($default, $keys, true) + 1) . ']' : '') . ' > ');
			$line = $this->line();
			if ($line === 'back') {
				return null;
			}
			if ($line === '' && $default !== null) {
				return $default;
			}
			if (ctype_digit($line) && isset($keys[(int)$line - 1])) {
				return $keys[(int)$line - 1];
			}
			if (isset($options[$line])) {
				return $line;
			}
			fwrite($this->out, "Choose one of the numbers shown.\n");
		}
	}

	/** @param bool $exact keep spaces: a password may begin or end with one */
	private function line(bool $exact = false): string {
		$line = fgets($this->in, self::MAXIMUM_LINE + 2);
		if ($line === false) {
			throw new RuntimeException('The terminal closed.');
		}
		if (!str_ends_with($line, "\n") && strlen($line) > self::MAXIMUM_LINE) {
			// Discard the rest of an over-long line so it cannot answer the next question.
			while (($rest = fgets($this->in, 4096)) !== false && !str_ends_with($rest, "\n")) {
			}
			return '';
		}
		if ($exact) {
			return rtrim($line, "\r\n");
		}
		return trim(preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/', '', $line) ?? '');
	}

	private function echo(bool $on): void {
		$process = @proc_open(['/bin/stty', $on ? 'echo' : '-echo'], [0 => $this->in, 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
		if (is_resource($process)) {
			proc_close($process);
		}
	}
}
