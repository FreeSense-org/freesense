<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use RuntimeException;

/* Read the first fresh-install journal format, which stored PF text without its compiler input. */
final class FormatOneGeneration {
	public static function restore(string $text, string $rulesRevision, string $natRevision): SavedCandidate {
		$error = 'Unsupported format-1 firewall generation.';
		if (strlen($text) > 65536 || !str_ends_with($text, "\n")) {
			throw new RuntimeException($error);
		}
		$lines = explode("\n", substr($text, 0, -1));
		if (count($lines) > 132) {
			throw new RuntimeException($error);
		}
		$nat = null;
		if (str_starts_with($lines[0], 'nat ')) {
			if (!preg_match('~^nat on ([a-z0-9_]+) inet from ([0-9.]+/[0-9]+) to any -> \(\1\) port 1024:65535$~D',
				array_shift($lines), $match)) {
				throw new RuntimeException($error);
			}
			$nat = ['device' => $match[1], 'network' => $match[2]];
		}
		if (array_shift($lines) !== 'block drop all' || array_shift($lines) !== PolicyPreview::LOOPBACK) {
			throw new RuntimeException($error);
		}
		if (end($lines) === 'pass out quick inet all tagged FS_LAN_PASS keep state (floating)') {
			array_pop($lines);
		}
		$lan = null;
		$rules = [];
		foreach ($lines as $line) {
			if (!preg_match('~^(pass|block drop) in quick on ([a-z0-9_]+) inet from (any|[0-9./]+) to (any|[0-9./]+)'
				. '(?: tag FS_LAN_PASS keep state \(floating\))?$~D', $line, $match)) {
				throw new RuntimeException($error);
			}
			$lan ??= $match[2];
			$rules[] = ['action' => $match[1] === 'pass' ? 'pass' : 'block', 'source' => $match[3], 'destination' => $match[4]];
		}
		$candidate = SavedCandidate::fromInput($rulesRevision, $natRevision, ['lan' => $lan, 'rules' => $rules, 'nat' => $nat]);
		if ($candidate->text !== $text) {
			throw new RuntimeException($error);
		}
		return $candidate;
	}
}
