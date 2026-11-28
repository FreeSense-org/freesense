<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\SmartDiagnostic;
use FreeSense\System\SmartQuery;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** Start a self-test on a drive, or abort the tests that are running on it. */
final readonly class SmartTestForm implements SystemCommand {
	public const string START = 'startSmartTest';
	public const string ABORT = 'abortSmartTests';

	public function __construct(private bool $abort = false, private SmartDiagnostic $diagnostic = new SmartDiagnostic()) {}

	public function path(): string { return SmartView::PATH . ($this->abort ? '/abort' : '/test'); }
	public function permission(): ApiPermission { return ApiPermission::RunSmartTest; }

	public function schema(?DOMDocument $document = null): array {
		$fields = ['device' => ['type' => 'string', 'format' => 'diskDevice', 'maxBytes' => 15, 'required' => true, 'label' => 'Drive']];
		if (!$this->abort) {
			$fields['type'] = ['type' => 'enum', 'choices' => array_keys(SmartQuery::TESTS), 'required' => true, 'label' => 'Test type'];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields]
			+ ($this->abort ? ['confirmation' => 'Abort all self-tests on the selected drive?'] : []);
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$store->withLockedDocument(function (DOMDocument $document) use ($authorize): void {
			$authorize($document);
		});
		try {
			return $this->diagnostic->control($values['device'], $this->abort ? null : $values['type']);
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the S.M.A.R.T. command.');
		} catch (RuntimeException) {
			throw new FormError(503, 'smart_unavailable', 'The drive could not be reached. Check that smartmontools is installed and the drive supports S.M.A.R.T.');
		}
	}
}
