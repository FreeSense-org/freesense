<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Firewall\Activation;

use InvalidArgumentException;
use RuntimeException;

/* Check a generated candidate with the installed FreeBSD PF parser. */
final class FsFilterSyntax {
	// Up to 128 logical rules can each expand to the 256 distinct one-byte ICMP types.
	public const int MAX_RULE_BYTES = 8388608;

	/** Return a bounded diagnostic on refusal, or null after a successful parse. */
	public function diagnostic(string $candidate): ?string {
		return $this->staged($candidate, fn (string $path): ?string => $this->parse($path, false)[1]);
	}

	/** The caller supplies the path from staged(). Check the ALTQ queue statements without loading them. */
	public function queues(string $path): void {
		$diagnostic = $this->parse($path, false, false, ['-n', '-A'])[1];
		if ($diagnostic !== null) {
			throw new InvalidArgumentException('PF parser rejected the traffic shaper queues: ' . $diagnostic);
		}
	}

	/** Keep the same private, complete file open for parse, load and verification. */
	public function staged(string $candidate, callable $operation): mixed {
		$file = tmpfile();
		if ($file === false) {
			throw new RuntimeException('Cannot create the private PF parser input.');
		}
		try {
			$path = stream_get_meta_data($file)['uri'];
			if ((fileperms($path) & 0777) !== 0600 || fwrite($file, $candidate) !== strlen($candidate) || !fflush($file)) {
				throw new RuntimeException('Cannot prepare the private PF parser input.');
			}
			return $operation($path);
		} finally {
			fclose($file);
		}
	}

	/** The caller supplies the path from staged(). Parse without changing the native configuration. */
	public function canonical(string $path, bool $tables = false): string {
		[$output, $diagnostic] = $this->parse($path, true, $tables);
		if ($diagnostic !== null) {
			throw new InvalidArgumentException('PF parser rejected the candidate: ' . $diagnostic);
		}
		return $output;
	}

	private function parse(string $path, bool $canonical, bool $tables = false, ?array $check = null): array {
		$args = $canonical ? ['-q', '-n', '-R', '-N', ...($tables ? ['-T', 'load'] : []), '-o', 'none', '-v'] : ($check ?? ['-n']);
		$process = proc_open(['/sbin/pfctl', ...$args, '-f', $path], [
			0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1],
		], $pipes);
		if ($process === false) {
			throw new RuntimeException('Cannot start the native PF parser.');
		}
		$output = '';
		$maxBytes = $canonical ? self::MAX_RULE_BYTES : 2048;
		try {
			while (!feof($pipes[1])) {
				$chunk = fread($pipes[1], 8192);
				if ($chunk === false) {
					throw new RuntimeException('Cannot read the native PF parser result.');
				}
				$output .= substr($chunk, 0, $maxBytes + 1 - strlen($output));
			}
		} finally {
			fclose($pipes[1]);
			$exit = proc_close($process);
		}
		if ($exit === 0) {
			if ($canonical && strlen($output) > $maxBytes) {
				throw new RuntimeException('Canonical PF output exceeded its size limit.');
			}
			return [$output, null];
		}
		$text = trim((string)preg_replace('/[^\x20-\x7e\n]/', ' ', str_replace($path, '[rules file]', $output)));
		return ['', $text !== '' ? substr($text, 0, 2048) : "PF parser exited with status $exit."];
	}
}
