<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use Closure;
use RuntimeException;

/* Run install steps in order without a shell. Stops at the first required step that fails and keeps the output for the log. */
final class PlanRunner {
	/** @var list<string> */
	private array $log = [];
	/** @var Closure(list<string>, ?string): array{0: int, 1: string} */
	private Closure $execute;

	/**
	 * @param ?Closure(list<string>, ?string): array{0: int, 1: string} $execute returns the exit code and the combined output of one command;
	 *        the second argument is the text for its standard input, if the step has any
	 * @param ?Closure(string): void $report receives each step label before it runs
	 */
	public function __construct(?Closure $execute = null, private ?Closure $report = null) {
		$this->execute = $execute ?? self::system(...);
	}

	/** @param list<InstallStep> $steps */
	public function run(array $steps): void {
		foreach ($steps as $step) {
			if ($this->report !== null) {
				($this->report)($step->label);
			}
			[$code, $output] = ($this->execute)($step->argv, $step->input);
			$this->log[] = '$ ' . $step->line() . ($step->input !== null || $output === '' ? '' : "\n" . rtrim($output)) . ($code === 0 ? '' : "\n[exit $code]");
			if ($code !== 0 && !$step->optional) {
				throw new RuntimeException("The step \"{$step->label}\" failed with exit code $code.");
			}
		}
	}

	public function log(): string {
		return implode("\n", $this->log) . ($this->log === [] ? '' : "\n");
	}

	/** @return array{0: int, 1: string} */
	private static function system(array $argv, #[\SensitiveParameter] ?string $input = null): array {
		$stdin = $input === null ? ['file', '/dev/null', 'r'] : ['pipe', 'r'];
		$process = proc_open($argv, [0 => $stdin, 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes);
		if ($process === false) {
			return [127, 'cannot start ' . $argv[0]];
		}
		if ($input !== null) {
			// A passphrase is short, so the pipe takes it in one write; closing it ends the input.
			fwrite($pipes[0], $input);
			fclose($pipes[0]);
		}
		$output = (string)stream_get_contents($pipes[1]);
		fclose($pipes[1]);
		return [proc_close($process), $output];
	}
}
