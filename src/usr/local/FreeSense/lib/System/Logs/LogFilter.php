<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Logs;

/**
 * The filters of the pinned log toolbar: a regular expression per field (time, process, pid, message) or one expression for the raw
 * view, case-insensitive, a leading `!` excludes the matches. Patterns are bounded and tested before use; a pattern that cannot compile
 * is refused, a match that exceeds the PCRE limits counts as no match.
 */
final readonly class LogFilter {
	public const int MAX_PATTERN = 128;
	public const array FIELDS = ['time', 'process', 'pid', 'message'];

	/**
	 * @param array<string,string> $fields field name => pattern, empty patterns removed; `expression` filters raw lines
	 * @param array<string,array{string,bool}> $compiled field name => [regular expression, excludes]
	 */
	private function __construct(private array $fields, private array $compiled = []) {}

	public static function none(): self {
		return new self([]);
	}

	/**
	 * @param array<string,string> $patterns
	 * @throws \InvalidArgumentException on an unknown field or a pattern that is too long or does not compile
	 */
	public static function from(array $patterns): self {
		$fields = [];
		$compiled = [];
		foreach ($patterns as $name => $pattern) {
			if (!in_array($name, [...self::FIELDS, 'expression'], true)) throw new \InvalidArgumentException("Unknown log filter $name.");
			if ($pattern === '') continue;
			if (strlen($pattern) > self::MAX_PATTERN || preg_match('/[\x00-\x1f\x7f]/', $pattern) === 1) {
				throw new \InvalidArgumentException("The $name filter is too long or contains control characters.");
			}
			$compiled[$name] = self::compile($pattern);
			$fields[$name] = $pattern;
		}
		return new self($fields, $compiled);
	}

	public function active(): bool {
		return $this->fields !== [];
	}

	/** @return array<string,string> */
	public function patterns(): array {
		return $this->fields;
	}

	/** @param array{time:string,process:string,pid:string,message:string} $entry */
	public function matchesEntry(array $entry): bool {
		foreach (self::FIELDS as $name) {
			if (isset($this->compiled[$name]) && !self::test($this->compiled[$name], $entry[$name])) return false;
		}
		return true;
	}

	public function matchesLine(string $line): bool {
		return !isset($this->compiled['expression']) || self::test($this->compiled['expression'], $line);
	}

	/** @return array{string,bool} delimiter-safe regular expression and whether matches are excluded */
	private static function compile(string $pattern): array {
		$exclude = str_starts_with($pattern, '!');
		$body = $exclude ? substr($pattern, 1) : $pattern;
		$regex = '~' . str_replace('~', '\~', $body) . '~iu';
		set_error_handler(static fn(): bool => true);
		try {
			$valid = preg_match($regex, '') !== false;
		} finally {
			restore_error_handler();
		}
		if ($body === '' || !$valid) throw new \InvalidArgumentException('The filter is not a usable regular expression.');
		return [$regex, $exclude];
	}

	/** @param array{string,bool} $compiled */
	private static function test(array $compiled, string $subject): bool {
		[$regex, $exclude] = $compiled;
		$limit = ini_get('pcre.backtrack_limit');
		ini_set('pcre.backtrack_limit', '20000');
		try {
			$hit = @preg_match($regex, $subject);
		} finally {
			ini_set('pcre.backtrack_limit', $limit === false ? '1000000' : $limit);
		}
		return $exclude ? $hit === 0 : $hit === 1;
	}
}
