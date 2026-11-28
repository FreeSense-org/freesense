<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

/** The timezone names installed under the zoneinfo directory, and the explanations of the inverted Etc/GMT zones. */
final readonly class TimezoneCatalog {
	public const string ROOT = '/usr/share/zoneinfo';
	private const string NAME = '~\A[A-Z][A-Za-z0-9_+\-]*(?:/[A-Za-z0-9_+\-]+){0,2}\z~';

	public function __construct(private string $root = self::ROOT) {}

	/** @return list<string> sorted names of regular files, up to three path levels deep, starting with a capital letter */
	public function names(): array {
		$names = [];
		$walk = function (string $directory, string $prefix, int $depth) use (&$walk, &$names): void {
			$entries = @scandir($directory);
			if ($entries === false) return;
			foreach ($entries as $entry) {
				if ($entry === '.' || $entry === '..') continue;
				$path = $directory . '/' . $entry;
				$name = $prefix . $entry;
				if (is_link($path)) continue;
				if (is_dir($path)) {
					if ($depth < 3 && preg_match('~\A[A-Z][A-Za-z0-9_+\-]*\z~', $entry) === 1) $walk($path, $name . '/', $depth + 1);
				} elseif (is_file($path) && preg_match(self::NAME, $name) === 1) {
					$names[] = $name;
				}
			}
		};
		$walk($this->root, '', 1);
		sort($names, SORT_STRING);
		return $names;
	}

	public function contains(string $name): bool {
		return preg_match(self::NAME, $name) === 1 && is_file($this->root . '/' . $name) && !is_link($this->root . '/' . $name);
	}

	/** Etc/GMT+N is N hours BEHIND GMT and Etc/GMT-N is AHEAD of it. Etc/GMT and Etc/GMT+0 stay unexplained. */
	public static function label(string $name): string {
		if (preg_match('~\AEtc/GMT([+-])([1-9][0-9]?)\z~', $name, $match) !== 1) return $name;
		$hours = (int)$match[2];
		return sprintf('%s (%d %s %s GMT)', $name, $hours, $hours === 1 ? 'hour' : 'hours', $match[1] === '+' ? 'BEHIND' : 'AHEAD of');
	}
}
