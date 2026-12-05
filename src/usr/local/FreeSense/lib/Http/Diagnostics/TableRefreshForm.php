<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Aliases\UrlAliases;
use FreeSense\Firewall\Aliases\UrlAliasService;
use FreeSense\Firewall\Aliases\UrlTables;
use FreeSense\Firewall\Automatic\BogonTables;
use FreeSense\Firewall\Diagnostics\TableDiagnostic;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use InvalidArgumentException;
use RuntimeException;

/**
 * Diagnostics > Tables "Update now" (the pinned diag_tables.php): download the bogon list of the table again, or refresh the URL
 * alias that owns it. Only those tables can be refreshed; every other table is the result of the confirmed policy.
 */
final readonly class TableRefreshForm implements SystemCommand {
	public const string OPERATION = 'refreshTable';

	public function __construct(private BogonTables $bogons = new BogonTables(), private ?UrlAliasService $urls = null) {}

	public function path(): string { return TablesView::PATH . '/refresh'; }
	public function permission(): ApiPermission { return ApiPermission::ChangeTables; }

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json',
			'fields' => ['table' => ['type' => 'string', 'format' => 'pfTableName', 'maxBytes' => 30, 'required' => true, 'label' => 'Table']]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$table = $values['table'];
		$document = $store->withLockedDocument(static function (DOMDocument $doc) use ($authorize): DOMDocument {
			$authorize($doc);
			return $doc;
		});
		$kind = TableDiagnostic::refreshKind($table);
		if ($kind === null) {
			throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', ['table' => 'This table cannot be updated here.']);
		}
		try {
			if ($kind === 'bogons') {
				$entries = $this->bogons->download($table);
				$this->bogons->load($table);
				return ['table' => $table, 'message' => "Updated: $entries entries."];
			}
			$alias = null;
			foreach (UrlAliases::entries($document) as $entry) {
				if (UrlTables::tableName($entry->name) === $table) {
					$alias = $entry->name;
				}
			}
			if ($alias === null) {
				throw new FormError(404, 'not_found', 'The URL alias of this table is gone. Refresh the page.');
			}
			$result = ($this->urls ?? new UrlAliasService($store))->update(true, $alias)[$alias] ?? null;
			if ($result === null || $result['error'] !== '') {
				throw new FormError(409, 'update_failed', 'Not updated: ' . ($result['error'] ?? 'the alias was not processed.'));
			}
			return ['table' => $table, 'message' => "Updated: {$result['entries']} entries."];
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidArgumentException|RuntimeException $error) {
			throw new FormError(503, 'update_failed', 'Not updated: ' . $error->getMessage());
		}
	}
}
