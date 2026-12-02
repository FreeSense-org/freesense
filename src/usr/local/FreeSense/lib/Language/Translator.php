<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Language;

/*
 * Translate English text with the entries of one language. The English text is the key, so an unknown text is its own
 * translation. Values go in as text, never as markup.
 */
final class Translator {
	/** The plural rules a catalogue can name in `_meta.plural`. */
	public const array RULES = ['one_other', 'other', 'french', 'slavic'];

	/** @var list<array{0:string,1:list<string>,2:string,3:string,4:string}>|null compiled once, when the first sentence needs them */
	private ?array $patterns = null;

	/** @param array<string,string|array<string,string>> $entries */
	public function __construct(private array $entries = [], private string $rule = 'one_other') {
		if (!in_array($rule, self::RULES, true)) {
			throw new \InvalidArgumentException('Unknown plural rule.');
		}
	}

	public static function fromCatalogue(Catalogue $catalogue): self {
		return new self($catalogue->entries, $catalogue->meta['plural']);
	}

	/** A text of the catalogue; a plural entry follows `$values['count']` when that is a number, else its "other" form. @param array<string,scalar|\Stringable> $values */
	public function text(string $english, array $values = []): string {
		$entry = $this->entries[$english] ?? $english;
		if (is_array($entry)) {
			$count = $values['count'] ?? null;
			$entry = (is_int($count) || is_float($count) || (is_string($count) && is_numeric($count)))
				? ($entry[self::category($this->rule, $count + 0)] ?? $entry['other'] ?? $english) : ($entry['other'] ?? $english);
		}
		return self::fill($entry, $values);
	}

	/**
	 * A sentence the server built: a catalogue text as it is, or one whose key has placeholders for the names and numbers
	 * in it. Longer fixed text is tried first; a part that is itself a sentence is translated too. Unknown text stays.
	 */
	public function message(string $text): string {
		if (isset($this->entries[$text])) {
			return $this->text($text);
		}
		foreach ($this->patterns() as [$key, $names, $expression, $head, $tail]) {
			if (($head !== '' && !str_starts_with($text, $head)) || ($tail !== '' && !str_ends_with($text, $tail))
				|| preg_match($expression, $text, $found) !== 1) {
				continue;
			}
			$values = [];
			foreach ($names as $index => $name) {
				$values[$name] = $this->part($found[$index + 1]);
			}
			return $this->text($key, $values);
		}
		return $text;
	}

	/** A name or number inside such a sentence, or a sentence of its own (a reason, often without its final period). */
	private function part(string $text): string {
		if (!str_contains($text, ' ')) {
			return $this->text($text);
		}
		$translated = $this->message($text);
		if ($translated !== $text) {
			return $translated;
		}
		$sentence = $this->message($text . '.');
		return $sentence === $text . '.' ? $text : (string)preg_replace('/\.\z/', '', $sentence);
	}

	/** @return list<array{0:string,1:list<string>,2:string,3:string,4:string}> key, names, expression, fixed start, fixed end */
	private function patterns(): array {
		if ($this->patterns !== null) {
			return $this->patterns;
		}
		$found = [];
		foreach ($this->entries as $key => $entry) {
			$key = (string)$key;
			$fixed = (string)preg_replace('/\{\w+\}/', '', $key);
			if (preg_match('/\{\w+\}/', $key) !== 1 || (self::length(trim($fixed)) <= 5 && !str_contains($key, '}; it {'))) {
				continue;
			}
			$found[] = [self::length($fixed), $key];
		}
		usort($found, static fn(array $a, array $b): int => $b[0] <=> $a[0]);
		$this->patterns = [];
		foreach ($found as [, $key]) {
			$parts = preg_split('/(\{\w+\})/', $key, -1, PREG_SPLIT_DELIM_CAPTURE);
			$names = [];
			$source = '';
			foreach ($parts as $part) {
				if (preg_match('/\A\{(\w+)\}\z/', $part, $name) !== 1) {
					$source .= preg_quote($part, '/');
					continue;
				}
				$names[] = $name[1];
				// A device name or a number is one word, so it can follow another placeholder.
				$source .= in_array($name[1], ['device', 'number'], true) ? '([^ ]+)' : '([^\n\r\x{2028}\x{2029}]+?)';
			}
			$tail = count($parts) % 2 === 1 ? $parts[count($parts) - 1] : '';
			$this->patterns[] = [$key, $names, '/\A' . $source . '\z/u', $parts[0], $tail];
		}
		return $this->patterns;
	}

	/** The form of an entry for `$count`; `{count}` is filled in with the count unless `$values` names it. */
	public function plural(string $key, int|float $count, array $values = []): string {
		$entry = $this->entries[$key] ?? $key;
		if (is_array($entry)) {
			$entry = $entry[self::category($this->rule, $count)] ?? $entry['other'] ?? $key;
		}
		return self::fill($entry, $values + ['count' => $count]);
	}

	/** The plural category of a count: zero, one, two, few, many or other. */
	public static function category(string $rule, int|float $count): string {
		$whole = is_int($count) || floor($count) === (float)$count;
		$count = abs($count);
		$integer = $whole ? (int)$count : 0;
		return match ($rule) {
			'one_other' => $whole && $integer === 1 ? 'one' : 'other',
			'french' => $count >= 0 && $count < 2 ? 'one' : 'other',
			'slavic' => !$whole ? 'other' : match (true) {
				$integer % 10 === 1 && $integer % 100 !== 11 => 'one',
				$integer % 10 >= 2 && $integer % 10 <= 4 && ($integer % 100 < 12 || $integer % 100 > 14) => 'few',
				default => 'many',
			},
			default => 'other',
		};
	}

	/** Characters, not bytes: the fixed text of a pattern decides which one is tried first. */
	private static function length(string $text): int {
		return (int)preg_match_all('/./su', $text);
	}

	private static function fill(string $text, array $values): string {
		if ($values === []) {
			return $text;
		}
		return preg_replace_callback('/\{(\w+)\}/', static fn(array $found): string => array_key_exists($found[1], $values)
			&& (is_scalar($values[$found[1]]) || $values[$found[1]] instanceof \Stringable) ? (string)$values[$found[1]] : $found[0], $text);
	}
}
