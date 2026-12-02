<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Language;

use InvalidArgumentException;

/*
 * The installed language files, `<base>/<owner>/<code>.json`: core first, then the other owners (Optional Packages) by
 * name. A later owner never replaces an earlier key. A file that fails validation is skipped and listed in problems(),
 * so one bad package file cannot take a language away. Results are kept in memory and reread when a file's time or
 * size changes, because the WebUI workers live a long time.
 */
final class Catalogues {
	/** Names a different language directory; the installed one is found relative to the library (/usr/local/share/FreeSense/lang). */
	public const string BASE_VARIABLE = 'FREESENSE_LANG_DIR';
	public const string CORE = 'core';
	/** English is built in: no file is needed. */
	public const array ENGLISH = ['code' => 'en_US', 'tag' => 'en-US', 'name' => 'English', 'native' => 'English', 'plural' => 'one_other', 'version' => 1];

	/** @var array<string,array{0:string,1:?Catalogue}> */
	private array $loaded = [];
	/** @var array{0:string,1:array<string,array>}|null */
	private ?array $languages = null;
	/** @var array<string,string> */
	private array $problems = [];

	private string $base;

	public function __construct(?string $base = null) {
		$this->base = $base ?? ((string)getenv(self::BASE_VARIABLE) !== '' ? (string)getenv(self::BASE_VARIABLE) : dirname(__DIR__, 3) . '/share/FreeSense/lang');
	}

	/** The owner directories that exist, core first. @return list<string> */
	public function owners(): array {
		$names = [];
		foreach (@scandir($this->base) ?: [] as $name) {
			if (preg_match('/\A[a-z][a-z0-9-]{0,47}\z/', $name) === 1 && is_dir("{$this->base}/$name") && !is_link("{$this->base}/$name")) {
				$names[] = $name;
			}
		}
		sort($names);
		return in_array(self::CORE, $names, true) ? [self::CORE, ...array_values(array_diff($names, [self::CORE]))] : $names;
	}

	/** The files of one language in merge order. @return list<string> */
	public function files(string $code): array {
		if (preg_match('/\A[a-z]{2,3}_[A-Z]{2}\z/', $code) !== 1) {
			return [];
		}
		$files = [];
		foreach ($this->owners() as $owner) {
			$path = "{$this->base}/$owner/$code.json";
			if (is_file($path) && !is_link($path)) {
				$files[] = $path;
			}
		}
		return $files;
	}

	/** The merged catalogue of a language, or null when no valid file exists (English has none). */
	public function load(string $code): ?Catalogue {
		$files = $this->files($code);
		$signature = self::signature($files);
		if (isset($this->loaded[$code]) && $this->loaded[$code][0] === $signature) {
			return $this->loaded[$code][1];
		}
		$merged = null;
		foreach ($files as $path) {
			try {
				$next = Catalogue::fromFile($path);
				if ($next->meta['code'] !== $code) {
					throw new InvalidArgumentException('_meta.code differs from the file name.');
				}
				unset($this->problems[$path]);
			} catch (InvalidArgumentException $error) {
				$this->problems[$path] = $error->getMessage();
				continue;
			}
			$merged = $merged === null ? $next : new Catalogue($merged->meta, $merged->entries + $next->entries);
		}
		$this->loaded[$code] = [$signature, $merged];
		return $merged;
	}

	/** The discovered languages by code, English first, from the `_meta` of the installed files. @return array<string,array> */
	public function available(): array {
		$codes = [];
		$files = [];
		foreach ($this->owners() as $owner) {
			foreach (@scandir("{$this->base}/$owner") ?: [] as $name) {
				if (preg_match('/\A([a-z]{2,3}_[A-Z]{2})\.json\z/', $name, $found) === 1 && is_file("{$this->base}/$owner/$name") && !is_link("{$this->base}/$owner/$name")) {
					$codes[$found[1]] = true;
					$files[] = "{$this->base}/$owner/$name";
				}
			}
		}
		$signature = self::signature($files);
		if ($this->languages !== null && $this->languages[0] === $signature) {
			return $this->languages[1];
		}
		$languages = [self::ENGLISH['code'] => self::ENGLISH];
		$found = array_keys($codes);
		sort($found);
		foreach ($found as $code) {
			$catalogue = $code === self::ENGLISH['code'] ? null : $this->load($code);
			if ($catalogue !== null) {
				$languages[$code] = $catalogue->meta;
			}
		}
		$this->languages = [$signature, $languages];
		return $languages;
	}

	/**
	 * What a language picker offers: code => native name, English first. A machine translation says so, so nobody takes
	 * it for reviewed text.
	 * @return array<string,string>
	 */
	public function choices(): array {
		$choices = [];
		foreach ($this->available() as $code => $meta) {
			$choices[$code] = $meta['native'] . (($meta['status'] ?? '') === 'machine' ? ' (machine translated)' : '');
		}
		return $choices;
	}

	/**
	 * Check every entry of one owner's directory, without the cache: path => reason for each file that cannot be used (a
	 * file that is not named `<code>.json` counts, so a stray file is reported, not silently ignored).
	 * @return array<string,string>
	 */
	public function validateOwner(string $owner): array {
		$problems = [];
		$directory = "{$this->base}/$owner";
		if (preg_match('/\A[a-z][a-z0-9-]{0,47}\z/', $owner) !== 1 || !is_dir($directory) || is_link($directory)) {
			return $problems;
		}
		foreach (@scandir($directory) ?: [] as $name) {
			$path = "$directory/$name";
			if ($name === '.' || $name === '..') {
				continue;
			}
			if (preg_match('/\A([a-z]{2,3}_[A-Z]{2})\.json\z/', $name, $found) !== 1 || !is_file($path) || is_link($path)) {
				$problems[$path] = 'Not a language file: ' . $name . '.';
				continue;
			}
			try {
				if (Catalogue::fromFile($path)->meta['code'] !== $found[1]) {
					throw new InvalidArgumentException('_meta.code differs from the file name.');
				}
			} catch (InvalidArgumentException $error) {
				$problems[$path] = $error->getMessage();
			}
		}
		return $problems;
	}

	/** Files skipped because they failed validation, path => reason. @return array<string,string> */
	public function problems(): array {
		return $this->problems;
	}

	private static function signature(array $files): string {
		$parts = [];
		foreach ($files as $path) {
			clearstatcache(true, $path);
			$parts[] = $path . '|' . (@filemtime($path) ?: 0) . '|' . (@filesize($path) ?: 0);
		}
		return implode("\n", $parts);
	}
}
