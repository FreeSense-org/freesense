<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/* Validate every dependency once, then materialize only the tables used by this candidate. */
final readonly class AliasGraph {
	public const int MAX_RESOLVED_MEMBERS = 20000;

	public static function validName(string $name): bool {
		return preg_match('/\A[a-zA-Z0-9_]{1,31}\z/', $name) === 1 && !ctype_digit($name)
			&& trim($name, '_') !== '' && !in_array(strtolower($name), ['port', 'pass'], true);
	}

	public static function requireName(string $name, string $field = 'name'): void {
		if (!self::validName($name)) {
			throw new InvalidField($field, 'Use 1–31 letters, digits or underscores and a non-reserved name.');
		}
		foreach (array_unique([$name, strtolower($name)]) as $candidate) {
			if (getprotobyname($candidate) !== false || getservbyname($candidate, 'tcp') !== false
				|| getservbyname($candidate, 'udp') !== false || getservbyname($candidate, 'sctp') !== false) {
				throw new InvalidField($field, 'This name is reserved for a native service or protocol.');
			}
		}
	}

	public function __construct(private array $definitions) {
		$complete = [];
		foreach (array_keys($definitions) as $name) {
			$this->visit($name, [], $complete);
		}
	}

	private function visit(string $name, array $path, array &$complete): void {
		if (isset($complete[$name])) {
			return;
		}
		if (!isset($this->definitions[$name])) {
			throw new InvalidField('members', "Referenced alias $name does not exist.");
		}
		if (isset($path[$name])) {
			throw new InvalidField('members', 'Alias reference cycle includes ' . implode(' → ', [...array_keys($path), $name]) . '.');
		}
		$path[$name] = true;
		foreach ($this->definitions[$name] as $member) {
			if ($member[0] === '@') {
				if (($this->definitions[substr($member, 1)] ?? null) === [UrlTables::EXTERNAL]) {
					throw new InvalidField('members', 'A URL alias with addresses can only be used directly in a rule.');
				}
				$this->visit(substr($member, 1), $path, $complete);
			}
		}
		$complete[$name] = true;
	}

	/** Source and destination alias names in a validated ordered rule list, including any disabled rows supplied. */
	public static function references(array $rules): array {
		$names = [];
		foreach ($rules as $rule) {
			foreach (['source', 'destination'] as $field) {
				$value = $rule[$field] ?? null;
				if (!is_string($value)) {
					throw new InvalidArgumentException('Expected source and destination address selectors.');
				}
				if (str_starts_with($value, '@')) {
					$name = substr($value, 1);
					if (!self::validName($name)) {
						throw new InvalidArgumentException('Invalid firewall alias reference.');
					}
					$names[$name] = true;
				}
			}
		}
		ksort($names, SORT_STRING);
		return array_keys($names);
	}

	private function requireReferences(array $rules): array {
		$names = self::references($rules);
		foreach ($names as $name) {
			if (!isset($this->definitions[$name])) {
				throw new InvalidField('members', "Firewall rule references missing alias $name.");
			}
		}
		return $names;
	}

	/** Disabled rows retain their references without occupying any native PF table space. */
	public function validateRules(array $rules): array {
		$names = $this->requireReferences($rules);
		$enabled = [];
		foreach ($rules as $rule) {
			if (array_key_exists('enabled', $rule) && !is_bool($rule['enabled'])) {
				throw new InvalidArgumentException('Expected a boolean firewall rule enabled flag.');
			}
			if ($rule['enabled'] ?? true) {
				$enabled[] = $rule;
			}
		}
		$this->forRules($enabled);
		return $names;
	}

	public function forRules(array $rules): array {
		return $this->resolve($this->requireReferences($rules));
	}

	public function resolve(array $names): array {
		$tables = [];
		$cache = [];
		$count = 0;
		foreach ($names as $name) {
			if (!isset($this->definitions[$name])) {
				throw new InvalidField('members', "Referenced alias $name does not exist.");
			}
			$members = array_values($this->expand($name, $cache));
			sort($members, SORT_STRING);
			$count += count($members);
			if ($count > self::MAX_RESOLVED_MEMBERS) {
				throw new InvalidField('members', 'Referenced alias tables exceed the total resolved membership limit.');
			}
			$tables[$name] = $members;
		}
		return $tables;
	}

	private function expand(string $name, array &$cache): array {
		if (isset($cache[$name])) {
			return $cache[$name];
		}
		$members = [];
		foreach ($this->definitions[$name] as $member) {
			if ($member[0] === '@') {
				$members += $this->expand(substr($member, 1), $cache);
			} else {
				$members[$member] = $member;
			}
			if (count($members) > self::MAX_RESOLVED_MEMBERS) {
				throw new InvalidField('members', "Resolved alias $name exceeds the membership limit.");
			}
		}
		return $cache[$name] = $members;
	}
}
