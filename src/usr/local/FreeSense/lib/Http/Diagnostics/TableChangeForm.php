<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Diagnostics\TableDiagnostic;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** Remove one address from a FreeSense table, or empty it. Constant tables of the confirmed policy are refused. */
final readonly class TableChangeForm implements SystemCommand {
	public const string REMOVE = 'removeTableEntry';
	public const string EMPTY = 'emptyTable';

	public function __construct(private bool $empty = false, private TableDiagnostic $diagnostic = new TableDiagnostic()) {}

	public function path(): string { return TablesView::PATH . ($this->empty ? '/empty' : '/entry'); }
	public function permission(): ApiPermission { return ApiPermission::ChangeTables; }

	public function schema(?DOMDocument $document = null): array {
		$fields = ['table' => ['type' => 'string', 'format' => 'pfTableName', 'maxBytes' => 30, 'required' => true, 'label' => 'Table']];
		if (!$this->empty) {
			$fields['entry'] = ['type' => 'string', 'format' => 'ipHostOrNetwork', 'maxBytes' => 49, 'required' => true, 'label' => 'Address'];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields,
			'confirmation' => $this->empty ? 'Remove all entries from this table?' : 'Remove this address from the table?'];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$store->withLockedDocument(function (DOMDocument $document) use ($authorize): void {
			$authorize($document);
		});
		try {
			return $this->empty ? $this->diagnostic->empty($values['table']) : $this->diagnostic->remove($values['table'], $values['entry']);
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the table change.');
		} catch (DomainException $error) {
			throw new FormError(409, 'table_constant', $error->getMessage());
		} catch (RuntimeException) {
			throw new FormError(503, 'tables_unavailable', 'The firewall table could not be changed.');
		}
	}
}
