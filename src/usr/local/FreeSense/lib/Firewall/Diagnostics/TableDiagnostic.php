<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Aliases\UrlAliases;
use FreeSense\Firewall\Aliases\UrlTables;
use FreeSense\Firewall\Automatic\BogonTables;
use DOMDocument;
use DomainException;
use FreeSense\Validation\InvalidField;
use Throwable;

/** List the live FreeSense-owned PF tables and, for a table that is not constant, change its members. */
final readonly class TableDiagnostic {
	public function __construct(private PfTables $tables = new PfTables()) {}

	/** Native table name => alias name, for every saved address alias. A table without a saved alias is a System table. */
	public static function labels(DOMDocument $doc): array {
		try {
			$labels = [];
			foreach (AliasCatalog::Addresses->draft($doc)['aliases'] as $alias) {
				$labels[AliasTables::nativeName($alias['name'])] = $alias['name'];
			}
			foreach (UrlAliases::entries($doc) as $alias) {
				$labels[UrlTables::tableName($alias->name)] = $alias->name;
			}
			return $labels;
		} catch (Throwable) {
			return [];
		}
	}

	/** What "Update now" does for a table: `bogons` (download the list again), `url` (refresh the URL alias) or null. */
	public static function refreshKind(string $table): ?string {
		return in_array($table, [BogonTables::TABLE4, BogonTables::TABLE6], true) ? 'bogons' : (UrlTables::ownTable($table) ? 'url' : null);
	}

	public function read(TableFilter $filter, array $labels): array {
		$listing = $this->tables->listing();
		$tables = [];
		foreach ($listing['tables'] as $name => $flags) {
			$tables[] = ['name' => $name, 'label' => $labels[$name] ?? $name, 'kind' => isset($labels[$name]) ? 'alias' : 'system',
				'constant' => PfTables::constant($flags), 'refresh' => self::refreshKind($name)];
		}
		usort($tables, static fn(array $a, array $b): int => [$a['label'], $a['name']] <=> [$b['label'], $b['name']]);
		if ($filter->table !== null && !isset($listing['tables'][$filter->table])) {
			throw new InvalidField('table', 'Select a listed table.');
		}
		$selected = $filter->table ?? ($tables[0]['name'] ?? null);
		$result = ['tables' => $tables, 'ignored' => $listing['ignored'], 'table' => null];
		if ($selected === null) {
			return $result;
		}
		$rows = [];
		$matched = 0;
		$entries = $this->tables->entries($selected);
		foreach ($entries as $entry) {
			if (!$filter->matches($entry)) continue;
			++$matched;
			if (count($rows) < $filter->limit) $rows[] = ['address' => $entry, 'kind' => str_contains($entry, '/') ? 'network' : 'host'];
		}
		$info = array_values(array_filter($tables, static fn(array $t): bool => $t['name'] === $selected))[0];
		$result['table'] = $info + ['total' => count($entries), 'matched' => $matched, 'rows' => $rows, 'truncated' => $matched > count($rows)];
		return $result;
	}

	private function changeable(string $table): void {
		$flags = $this->tables->listing()['tables'][$table] ?? null;
		if ($flags === null) {
			throw new InvalidField('table', 'Select a listed table.');
		}
		if (PfTables::constant($flags)) {
			throw new DomainException('This table belongs to the confirmed firewall policy and cannot be changed.');
		}
	}

	public function remove(string $table, string $entry): array {
		$this->changeable($table);
		if (!in_array($entry, $this->tables->entries($table), true)) {
			throw new InvalidField('entry', 'This address is not in the table.');
		}
		return ['table' => $table, 'entry' => $entry, 'remaining' => $this->tables->remove($table, $entry)];
	}

	public function empty(string $table): array {
		$this->changeable($table);
		$this->tables->flush($table);
		return ['table' => $table, 'remaining' => 0];
	}
}
