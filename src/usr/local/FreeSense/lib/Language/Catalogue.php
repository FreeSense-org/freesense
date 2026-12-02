<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Language;

use FreeSense\Config\JsonInput;
use InvalidArgumentException;
use stdClass;

/*
 * One validated language file: `_meta` and the English text -> translation entries. A value is a string or a plural
 * object. The rules are mirrored by tools/lang.py (check); change both together.
 */
final readonly class Catalogue {
	public const int MAX_BYTES = 2 * 1024 * 1024;
	public const int MAX_ENTRIES = 20000;
	public const int MAX_KEY = 2000;
	public const int MAX_VALUE = 8000;
	public const array META_KEYS = ['code', 'tag', 'name', 'native', 'plural', 'version'];
	/** Optional: "machine" marks a machine translation that no native speaker reviewed yet. */
	public const array STATUSES = ['machine', 'reviewed'];
	public const array FORMS = ['zero', 'one', 'two', 'few', 'many', 'other'];

	/**
	 * @param array{code:string,tag:string,name:string,native:string,plural:string,version:int,status?:string} $meta
	 * @param array<string,string|array<string,string>> $entries
	 */
	public function __construct(public array $meta, public array $entries) {}

	public static function fromFile(string $path): self {
		$size = @filesize($path);
		if ($size === false || $size > self::MAX_BYTES) {
			throw new InvalidArgumentException('The language file is missing or larger than ' . self::MAX_BYTES . ' bytes.');
		}
		$json = @file_get_contents($path, false, null, 0, self::MAX_BYTES + 1);
		if ($json === false) {
			throw new InvalidArgumentException('The language file is unreadable.');
		}
		return self::fromJson($json);
	}

	public static function fromJson(string $json): self {
		if (preg_match('//u', $json) !== 1) {
			throw new InvalidArgumentException('A language file must be UTF-8.');
		}
		$data = JsonInput::decode($json, self::MAX_BYTES);
		if (!$data instanceof stdClass) {
			throw new InvalidArgumentException('A language file must be a JSON object.');
		}
		$fields = get_object_vars($data);
		$meta = self::meta($fields['_meta'] ?? null);
		unset($fields['_meta']);
		if (count($fields) > self::MAX_ENTRIES) {
			throw new InvalidArgumentException('A language file holds at most ' . self::MAX_ENTRIES . ' entries.');
		}
		$entries = [];
		foreach ($fields as $key => $value) {
			// PHP turns a numeric name into an integer key; the text is the same.
			$entries[$key] = self::entry((string)$key, $value);
		}
		return new self($meta, $entries);
	}

	/** The `{name}` placeholders of a text, sorted. */
	public static function placeholders(string $text): array {
		preg_match_all('/\{(\w+)\}/', $text, $found);
		$names = array_values(array_unique($found[1]));
		sort($names);
		return $names;
	}

	/** The length in characters; the text is valid UTF-8. */
	private static function length(string $text): int {
		return strlen($text) <= 4 * self::MAX_VALUE + 4 ? (int)preg_match_all('/./su', $text) : PHP_INT_MAX;
	}

	public static function plain(string $text): bool {
		return preg_match('/[\x00-\x1F\x7F]/', $text) !== 1;
	}

	private static function meta(mixed $meta): array {
		if (!$meta instanceof stdClass) {
			throw new InvalidArgumentException('A language file needs a _meta object.');
		}
		$meta = get_object_vars($meta);
		$status = [];
		if (array_key_exists('status', $meta)) {
			if (!is_string($meta['status']) || !in_array($meta['status'], self::STATUSES, true)) {
				throw new InvalidArgumentException('_meta.status must be one of ' . implode(', ', self::STATUSES) . '.');
			}
			$status = ['status' => $meta['status']];
			unset($meta['status']);
		}
		$names = array_keys($meta);
		sort($names);
		$expected = self::META_KEYS;
		sort($expected);
		if ($names !== $expected) {
			throw new InvalidArgumentException('_meta must hold exactly ' . implode(', ', self::META_KEYS) . '.');
		}
		if (!is_string($meta['code']) || preg_match('/\A[a-z]{2,3}_[A-Z]{2}\z/', $meta['code']) !== 1) {
			throw new InvalidArgumentException('_meta.code must look like de_DE.');
		}
		if (!is_string($meta['tag']) || preg_match('/\A[a-z]{2,3}(?:-[A-Za-z0-9]{2,8}){0,3}\z/', $meta['tag']) !== 1) {
			throw new InvalidArgumentException('_meta.tag must be a language tag such as de-DE.');
		}
		foreach (['name', 'native'] as $name) {
			if (!is_string($meta[$name]) || $meta[$name] === '' || self::length($meta[$name]) > 64 || !self::plain($meta[$name])) {
				throw new InvalidArgumentException("_meta.$name must be 1 to 64 characters of plain text.");
			}
		}
		if (!is_string($meta['plural']) || !in_array($meta['plural'], Translator::RULES, true)) {
			throw new InvalidArgumentException('_meta.plural must be one of ' . implode(', ', Translator::RULES) . '.');
		}
		if ($meta['version'] !== 1) {
			throw new InvalidArgumentException('_meta.version must be 1.');
		}
		return ['code' => $meta['code'], 'tag' => $meta['tag'], 'name' => $meta['name'], 'native' => $meta['native'],
			'plural' => $meta['plural'], 'version' => 1] + $status;
	}

	private static function entry(string $key, mixed $value): string|array {
		if ($key === '' || self::length($key) > self::MAX_KEY || !self::plain($key)) {
			throw new InvalidArgumentException('A key must be 1 to ' . self::MAX_KEY . ' characters of plain text.');
		}
		$shown = (preg_match('/\A.{0,60}/su', $key, $head) === 1 ? $head[0] : '');
		if ($value instanceof stdClass) {
			$forms = get_object_vars($value);
			if ($forms === [] || !isset($forms['other']) || array_diff(array_keys($forms), self::FORMS) !== []) {
				throw new InvalidArgumentException("A plural object needs an \"other\" form and only known forms: $shown");
			}
		} else {
			$forms = [$value];
		}
		$expected = self::placeholders($key);
		// A form for one item may say it in words ("Every minute") and leave {count} out; only "other" must carry it.
		$withoutCount = array_values(array_diff($expected, ['count']));
		foreach ($forms as $form => $text) {
			if (!is_string($text) || $text === '' || self::length($text) > self::MAX_VALUE || !self::plain($text)) {
				throw new InvalidArgumentException("A translation must be 1 to " . self::MAX_VALUE . " characters of plain text: $shown");
			}
			$found = self::placeholders($text);
			if ($found !== $expected && !($value instanceof stdClass && $form !== 'other' && $found === $withoutCount)) {
				throw new InvalidArgumentException("The placeholders differ from the English text: $shown");
			}
		}
		return $value instanceof stdClass ? $forms : $forms[0];
	}
}
