<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use InvalidArgumentException;

/** Closed, literal memberships for the tables referenced by one immutable PF generation. */
final readonly class AliasTables {
	public array $native;
	/** @var array<string,true> aliases whose table members follow a downloaded list */
	public array $external;

	/** @param list<array> $records validated rule records for this generation */
	public function __construct(public array $members, array $records, public array $portSets = []) {
		PortAliasBindings::verify($portSets, $records);
		$used = array_fill_keys(AliasGraph::references($records), true);
		if (count($members) > AddressAliases::MAX_ALIASES || array_diff_key($used, $members) || array_diff_key($members, $used)) {
			throw new InvalidArgumentException('The candidate must include exactly the static aliases referenced by its rules.');
		}
		$native = $external = [];
		$total = 0;
		foreach ($members as $name => $rows) {
			if (!is_string($name) || !AddressAliases::validName($name) || !is_array($rows) || !array_is_list($rows) || $rows === []) {
				throw new InvalidArgumentException('Invalid static alias name or membership in the firewall candidate.');
			}
			if ($rows === [UrlTables::EXTERNAL]) {
				$external[$name] = true;
				continue;
			}
			$total += count($rows);
			if ($total > AddressAliases::MAX_RESOLVED_MEMBERS) {
				throw new InvalidArgumentException('The resolved address aliases exceed the firewall candidate limit.');
			}
			$previous = null;
			foreach ($rows as $row) {
				if (!is_string($row) || AddressAliases::canonicalLiteral($row) !== $row || ($previous !== null && strcmp($previous, $row) >= 0)) {
					throw new InvalidArgumentException('Candidate table members must be canonical, unique literals in sorted order.');
				}
				$previous = $row;
			}
			$table = self::nativeName($name);
			if (isset($native[$table])) {
				throw new InvalidArgumentException('Two aliases resolve to the same PF table name.');
			}
			$native[$table] = $rows;
		}
		ksort($native, SORT_STRING);
		$this->native = $native;
		$this->external = $external;
	}

	public static function nativeName(string $name): string {
		return 'fs20a_' . substr(hash('sha256', $name), 0, 24);
	}

	public function operand(string $match): string {
		if (!str_starts_with($match, '@')) {
			return $match;
		}
		$name = substr($match, 1);
		if (!isset($this->members[$name])) {
			throw new InvalidArgumentException('The selected address alias has no resolved membership.');
		}
		return '<' . (isset($this->external[$name]) ? UrlTables::tableName($name) : self::nativeName($name)) . '>';
	}

	/** The same address alias may be used by filtering and translation. */
	public function combinedNative(?self ...$others): array {
		$native = $this->native;
		foreach ($others as $other) {
			if ($other === null) {
				continue;
			}
			foreach (array_intersect_key($native, $other->native) as $name => $members) {
				if ($members !== $other->native[$name]) {
					throw new InvalidArgumentException('Filter and NAT refer to different versions of the same address alias.');
				}
			}
			$native += $other->native;
		}
		if (count($native) > AddressAliases::MAX_ALIASES || array_sum(array_map('count', $native)) > AddressAliases::MAX_RESOLVED_MEMBERS) {
			throw new InvalidArgumentException('Filter and NAT aliases exceed the aggregate table limit.');
		}
		ksort($native, SORT_STRING);
		return $native;
	}

	public function declarations(): string {
		return self::renderNative($this->native);
	}

	public static function renderNative(array $native): string {
		$text = '';
		foreach ($native as $name => $members) {
			$text .= "table <$name> const { " . implode(', ', $members) . " }\n";
		}
		return $text;
	}
}
