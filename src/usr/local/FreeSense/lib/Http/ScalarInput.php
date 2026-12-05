<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Validation\TextFormat;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use stdClass;

/* The wire types and bounds shared by System and package management forms. */
final class ScalarInput {
	private const int MAX_TEXT_BYTES = 67108864;
	private const int MAX_LIST_ITEMS = 5000;

	/** Validate a registered descriptor once, converting a nested JSON item descriptor to a PHP array. */
	public static function validateDescriptor(array $field): array {
		if (!is_string($field['type'] ?? null)) {
			throw new InvalidArgumentException('Expected a named scalar field type.');
		}
		if (array_key_exists('required', $field) && !is_bool($field['required'])) {
			throw new InvalidArgumentException('Invalid required field flag.');
		}
		$allowed = match ($field['type']) {
			'boolean' => ['trueUnavailable'], 'revision' => [], 'integer' => ['min', 'max'], 'enum' => ['choices'],
			'string' => ['minBytes', 'maxBytes', 'minChars', 'maxChars', 'format', 'sensitive', 'reserved', 'directoryRoot'],
			'list' => ['minItems', 'maxItems', 'unique', 'items', 'maxCsvBytes'],
			'record' => ['fields', 'checks'],
			default => throw new InvalidArgumentException('Unrecognized scalar field type.'),
		};
		if (array_diff(array_keys($field), ['type', 'required', 'label', ...$allowed]) !== []
			|| (array_key_exists('label', $field) && (!is_string($field['label']) || trim($field['label']) === ''))) {
			throw new InvalidArgumentException('Invalid field descriptor property or label.');
		}
		switch ($field['type']) {
			case 'record':
				$members = $field['fields'] ?? [];
				$members = $members instanceof stdClass ? get_object_vars($members) : $members;
				if (!is_array($members) || !$members || count($members) > 32) {
					throw new InvalidArgumentException('A record requires 1 to 32 named scalar fields.');
				}
				foreach ($members as $key => $member) {
					$member = $member instanceof stdClass ? get_object_vars($member) : $member;
					if (!is_string($key) || !preg_match('/\A[a-z][a-zA-Z0-9_]{0,47}\z/', $key) || in_array($key, ['constructor', 'prototype'], true)
						|| !is_array($member) || !is_bool($member['required'] ?? null) || isset($member['sensitive'])
						|| !in_array($member['type'] ?? null, ['string','enum','integer','boolean'], true)) {
						throw new InvalidArgumentException('Invalid record member.');
					}
					$members[$key] = self::validateDescriptor($member);
				}
				$field['fields'] = $members;
				if (isset($field['checks'])) {
					$field['checks'] = FormConditions::register($field['checks'], $members);
				}
				break;
			case 'boolean':
				if (array_key_exists('trueUnavailable', $field) && (!is_string($field['trueUnavailable']) || trim($field['trueUnavailable']) === ''
					|| strlen($field['trueUnavailable']) > 160)) {
					throw new InvalidArgumentException('Expected a short reason this switch cannot be enabled.');
				}
				break;
			case 'revision':
				break;
			case 'integer':
				self::bounds($field['min'] ?? null, $field['max'] ?? null, PHP_INT_MIN, PHP_INT_MAX);
				break;
			case 'enum':
				$choices = $field['choices'] ?? null;
				if (!is_array($choices) || !array_is_list($choices) || $choices === []) {
					throw new InvalidArgumentException('Expected a list of choices.');
				}
				foreach ($choices as $choice) {
					if (!is_string($choice) || preg_match('//u', $choice) !== 1) {
						throw new InvalidArgumentException('Expected UTF-8 text choices.');
					}
				}
				if (count(array_unique($choices, SORT_STRING)) !== count($choices)) {
					throw new InvalidArgumentException('Repeated field choice.');
				}
				break;
			case 'string':
				if (array_key_exists('directoryRoot',$field) && (!is_string($field['directoryRoot'])
					|| !self::directoryPath($field['directoryRoot']) || strlen($field['directoryRoot']) > ($field['maxBytes'] ?? 0))) {
					throw new InvalidArgumentException('Expected a bounded absolute directory root.');
				}
				if (array_key_exists('sensitive', $field) && !is_bool($field['sensitive'])) {
					throw new InvalidArgumentException('The sensitive field flag must be a Boolean.');
				}
				$limits = $field + ['minBytes' => 0, 'minChars' => 0, 'maxChars' => $field['maxBytes'] ?? null];
				if (array_key_exists('reserved', $field)) {
					$names = $field['reserved'];
					if (!is_array($names) || !array_is_list($names) || count($names) > 256) {
						throw new InvalidArgumentException('Expected a bounded list of reserved names.');
					}
					foreach ($names as $name) {
						if (!is_string($name) || !preg_match('/\A[a-z0-9_]{1,64}\z/', $name)) {
							throw new InvalidArgumentException('Expected a lowercase ASCII reserved name.');
						}
					}
				}
				self::bounds($limits['minBytes'], $limits['maxBytes'] ?? null, 0, self::MAX_TEXT_BYTES);
				self::bounds($limits['minChars'], $limits['maxChars'], 0, self::MAX_TEXT_BYTES);
				if ($limits['maxBytes'] < 1 || $limits['minChars'] > $limits['maxBytes']
					|| $limits['minBytes'] > 4 * $limits['maxChars']
					|| (array_key_exists('format', $field) && (!is_string($field['format']) || TextFormat::tryFrom($field['format']) === null))) {
					throw new InvalidArgumentException('Invalid text format or length.');
				}
				break;
			case 'list':
				$limits = $field + ['minItems' => 0, 'unique' => false];
				self::bounds($limits['minItems'], $limits['maxItems'] ?? null, 0, self::MAX_LIST_ITEMS);
				$items = $field['items'] ?? null;
				if ($items instanceof stdClass) {
					$items = get_object_vars($items);
				}
				if ($limits['maxItems'] < 1 || !is_bool($limits['unique']) || !is_array($items)
					|| ($items['type'] ?? null) === 'list' || array_key_exists('required', $items) || isset($items['sensitive'])) {
					throw new InvalidArgumentException('Invalid repeated field descriptor.');
				}
				$field['items'] = self::validateDescriptor($items);
				if (array_key_exists('maxCsvBytes', $field)) {
					self::bounds(1, $field['maxCsvBytes'], 1, self::MAX_TEXT_BYTES);
					if ($items['type'] !== 'string') {
						throw new InvalidArgumentException('A comma-separated byte limit requires text items.');
					}
				}
				break;
		}
		return $field;
	}

	private static function directoryPath(string $path): bool {
		return str_starts_with($path,'/') && array_all(explode('/',substr($path,1)),static fn(string $part): bool => TextFormat::Filename->accepts($part));
	}

	private static function bounds(mixed $min, mixed $max, int $floor, int $ceiling): void {
		if (!is_int($min) || !is_int($max) || $min < $floor || $min > $max || $max > $ceiling) {
			throw new InvalidArgumentException('Invalid field bounds.');
		}
	}

	/** Normalize named values from a diagnostic query using the shared form types and checks. */
	public static function query(array $input, array $fields, array $checks = []): array {
		if (array_diff_key($input, $fields)) {
			throw new InvalidArgumentException('Remove unsupported diagnostic filter fields.');
		}
		$values = [];
		foreach ($fields as $key => $field) {
			if (!array_key_exists($key, $input) && !array_key_exists('default', $field)) continue;
			$value = array_key_exists($key, $input) ? $input[$key] : $field['default'];
			try {
				$values[$key] = self::normalize($value, $field, true);
			} catch (InvalidArgumentException $error) {
				throw new InvalidField($key, $error->getMessage());
			}
		}
		foreach (FormConditions::errors($checks, $values) as $key => $message) {
			throw new InvalidField($key, $message);
		}
		return $values;
	}

	/** Normalize a submitted value according to a validated descriptor. Optional absence is handled by FormInput. */
	public static function normalize(mixed $value, array $field, bool $multipart): mixed {
		switch ($field['type']) {
			case 'record':
				$members = $value instanceof stdClass ? get_object_vars($value) : $value;
				if ($multipart || !is_array($members) || (array_is_list($members) && !$value instanceof stdClass)
					|| array_diff_key($members, $field['fields'])) {
					throw new InvalidArgumentException('Submit a JSON record with its registered fields.');
				}
				$result = [];
				foreach ($field['fields'] as $key => $member) {
					if (!array_key_exists($key, $members) && !$member['required']) {
						continue;
					}
					try {
						$result[$key] = self::normalize($members[$key] ?? null, $member, false);
					} catch (InvalidArgumentException $error) {
						throw new InvalidArgumentException(($member['label'] ?? $key) . ' · ' . $error->getMessage());
					}
				}
				$errors = FormConditions::errors($field['checks'] ?? [], $result);
				if ($errors) {
					throw new InvalidArgumentException(reset($errors));
				}
				return $result;
			case 'revision':
				if (!is_string($value) || preg_match('/\A[0-9a-f]{64}\z/', $value) !== 1) {
					throw new InvalidArgumentException('Reload to obtain a valid edit revision.');
				}
				return $value;
			case 'enum':
				if (!in_array($value, $field['choices'], true)) {
					throw new InvalidArgumentException('Select a listed value.');
				}
				return $value;
			case 'boolean':
				if ($multipart && in_array($value, ['true', 'false'], true)) {
					$value = $value === 'true';
				}
				if ($value === true && isset($field['trueUnavailable'])) throw new InvalidArgumentException($field['trueUnavailable']);
				if (!is_bool($value)) {
					throw new InvalidArgumentException('Select true or false.');
				}
				return $value;
			case 'integer':
				if ($multipart && is_string($value) && preg_match('/\A(?:0|-?[1-9][0-9]*)\z/', $value) === 1) {
					$value = filter_var($value, FILTER_VALIDATE_INT);
				}
				if (!is_int($value) || $value < $field['min'] || $value > $field['max']) {
					throw new InvalidArgumentException('Enter an integer within the listed limits.');
				}
				return $value;
			case 'string':
				if (!is_string($value) || strlen($value) > $field['maxBytes'] || strlen($value) < ($field['minBytes'] ?? 0)
					|| preg_match('//u', $value) !== 1) {
					throw new InvalidArgumentException('Enter text in the specified format and length.');
				}
				$format = isset($field['format']) ? TextFormat::from($field['format']) : null;
				if (isset($field['directoryRoot']) && (!self::directoryPath($value)
					|| ($value !== $field['directoryRoot'] && !str_starts_with($value,$field['directoryRoot'].'/')))) {
					throw new InvalidArgumentException('Choose the managed directory or a named subdirectory beneath it.');
				}
				if (in_array(strtolower($value), $field['reserved'] ?? [], true)) {
					throw new InvalidArgumentException('Choose an unreserved name.');
				}
				if ($format !== null && !$format->accepts($value)) {
					throw new InvalidArgumentException('Enter a valid ' . $format->description() . '.');
				}
				if (isset($field['minChars']) || isset($field['maxChars'])) {
					$count = preg_match_all('/./us', $value);
					if ($count === false || $count < ($field['minChars'] ?? 0) || $count > ($field['maxChars'] ?? PHP_INT_MAX)) {
						throw new InvalidArgumentException('Enter text within the specified character limits.');
					}
				}
				return $value;
			case 'list':
				// Repeated multipart parts use name[]. A single unindexed name=[] represents a present empty list.
				if ($multipart && $value === '[]') {
					$value = [];
				}
				if (!is_array($value) || !array_is_list($value) || count($value) < ($field['minItems'] ?? 0)
					|| count($value) > $field['maxItems']) {
					throw new InvalidArgumentException('Submit a list within the allowed item count.');
				}
				$result = [];
				$seen = [];
				foreach ($value as $i => $item) {
					try {
						$normalized = self::normalize($item, $field['items'], $multipart);
					} catch (InvalidArgumentException $error) {
						throw new InvalidArgumentException('Item ' . ($i + 1) . ' · ' . $error->getMessage());
					}
					if ($field['unique'] ?? false) {
						$key = in_array($field['items']['format'] ?? null, [TextFormat::Ipv6RoutedHost->value, TextFormat::Ip->value,
							TextFormat::DnsUpstream->value, TextFormat::DnsEndpoint->value], true)
							? inet_pton(explode('#', $normalized, 2)[0]) : $normalized;
						if (in_array($key, $seen, true)) {
							throw new InvalidArgumentException('Remove repeated values.');
						}
						$seen[] = $key;
					}
					$result[] = $normalized;
				}
				if (isset($field['maxCsvBytes']) && strlen(implode(',', $result)) > $field['maxCsvBytes']) {
					throw new InvalidArgumentException('The list including commas exceeds ' . $field['maxCsvBytes'] . ' bytes.');
				}
				return $result;
			default:
				throw new InvalidArgumentException('Unrecognized scalar field type.');
		}
	}
}
