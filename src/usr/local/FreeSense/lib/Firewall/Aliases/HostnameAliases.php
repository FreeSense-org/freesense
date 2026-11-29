<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Aliases;

use DomainException;
use FreeSense\Dns\LocalAddressLookup;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Approved hostname expressions and their closed numeric observations for one set of filter tables. */
final readonly class HostnameAliases {
	private function __construct(public array $sources, public array $answers, public array $tables) {}

	public static function sources(array $expanded): array {
		$selected = array_filter($expanded, static fn(array $members): bool => array_any($members, static fn(string $value): bool =>
			$value !== UrlTables::EXTERNAL && AddressAliases::canonicalLiteral($value) === null));
		ksort($selected, SORT_STRING);
		return $selected;
	}

	/** Substitute only the dynamic names referenced by this individual owner. */
	public function bind(array $tables): array {
		return array_replace($tables, array_intersect_key($this->tables, $tables));
	}

	private static function names(array $sources): array {
		if (!$sources || count($sources) > AddressAliases::MAX_ALIASES) throw new InvalidArgumentException('Invalid hostname alias catalog.');
		$names = [];
		$count = 0;
		$previous = null;
		foreach ($sources as $alias=>$members) {
			if (!is_string($alias) || !AliasGraph::validName($alias) || ($previous !== null && strcmp($previous,$alias) >= 0)
				|| !is_array($members) || !array_is_list($members) || ($count += count($members)) > AliasGraph::MAX_RESOLVED_MEMBERS) {
				throw new InvalidArgumentException('Invalid hostname alias source.');
			}
			$previous = $alias;
			$last = null;
			$dynamic = false;
			foreach ($members as $value) {
				if (!is_string($value) || ($last !== null && strcmp($last,$value) >= 0)) throw new InvalidArgumentException('Alias inputs must be sorted and unique.');
				if (AddressAliases::canonicalLiteral($value) !== $value) {
					if (AddressAliases::hostname($value) !== $value) throw new InvalidArgumentException('Invalid approved DNS operand.');
					$names[$value] = true;
					$dynamic = true;
				}
				$last = $value;
			}
			if (!$dynamic) throw new InvalidArgumentException('Expected a dynamic hostname table.');
		}
		if (count($names) > 32) throw new InvalidField('members','Up to 32 distinct hostnames can be referenced by the approved filter.');
		ksort($names, SORT_STRING);
		return array_keys($names);
	}

	public static function fromInput(array $input): self {
		if (array_keys($input) !== ['sources','answers'] || !is_array($input['sources']) || !is_array($input['answers'])) {
			throw new InvalidArgumentException('Invalid closed hostname inputs.');
		}
		$names = self::names($input['sources']);
		if (array_keys($input['answers']) !== $names) throw new InvalidArgumentException('DNS observations must match the exact approved names.');
		foreach ($input['answers'] as $addresses) {
			if (!is_array($addresses) || !array_is_list($addresses) || !$addresses || count($addresses) > 32) throw new InvalidArgumentException('Invalid DNS address set.');
			$last = null;
			foreach ($addresses as $address) {
				if (!is_string($address) || str_contains($address,'/') || AddressAliases::canonicalLiteral($address) !== $address
					|| ($last !== null && strcmp($last,$address) >= 0)) throw new InvalidArgumentException('DNS membership needs unique sorted canonical IP addresses.');
				$last = $address;
			}
		}
		$tables = [];
		$total = 0;
		foreach ($input['sources'] as $alias=>$values) {
			$table = [];
			foreach ($values as $value) foreach ($input['answers'][$value] ?? [$value] as $address) $table[$address] = true;
			$rows = array_keys($table);
			sort($rows, SORT_STRING);
			if (($total += count($rows)) > AliasGraph::MAX_RESOLVED_MEMBERS) throw new InvalidArgumentException('Resolved hostname tables exceed the total member limit.');
			$tables[$alias] = $rows;
		}
		return new self($input['sources'],$input['answers'],$tables);
	}

	public static function resolve(array $sources, ?self $previous = null, ?callable $lookup = null): self {
		$names = self::names($sources);
		$found = ($lookup ?? LocalAddressLookup::query(...))($names);
		$answers = [];
		foreach ($names as $name) {
			$known = $previous?->answers[$name] ?? [];
			$fresh = [];
			foreach ([4,6] as $family) {
				$rows = $found[$name][$family] ?? null;
				if ($rows === null && !$known) throw new DomainException("A complete DNS observation is required to approve $name.");
				foreach ($rows ?? array_filter($known, static fn(string $ip): bool => str_contains($ip,':') === ($family === 6)) as $ip) {
					$fresh[$ip] = true;
				}
			}
			$values = $fresh ? array_keys($fresh) : $known;
			if (!$values) throw new DomainException("Resolve $name to an address before approving this firewall generation.");
			sort($values,SORT_STRING);
			$answers[$name] = $values;
		}
		if ($previous?->sources === $sources && $previous->answers === $answers) return $previous;
		return self::fromInput(['sources'=>$sources,'answers'=>$answers]);
	}

	/** Read previously approved numeric observations without querying a resolver from a status request. */
	public function observed(array $names): array {
		$out = [];
		foreach ($names as $name) {
			if (!isset($this->answers[$name])) continue;
			$out[$name] = [4=>[], 6=>[]];
			foreach ($this->answers[$name] as $ip) $out[$name][str_contains($ip, ':') ? 6 : 4][] = $ip;
		}
		return $out;
	}

	public function input(): array { return ['sources'=>$this->sources, 'answers'=>$this->answers]; }

	public function comment(): string {
		return '# FreeSense approved hostname aliases ' . hash('sha256', json_encode($this->input(), JSON_THROW_ON_ERROR)) . "\n";
	}
}
