<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Crash\CrashReader;
use FreeSense\Validation\InvalidField;

/** Diagnostics > Crash Reporter deletions. Nothing is uploaded anywhere; the data stays on the appliance. */
enum CrashReporterForm: string implements SystemCommand {
	case DeleteAll = 'deleteCrashData';
	case DeleteOne = 'deleteCrashFile';

	public const string PAGE = '/diagnostics/crash-reporter';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::DeleteAll => '/delete', self::DeleteOne => '/delete-file',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditCrashReporter;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = $this === self::DeleteAll
			? ['revision' => ['type' => 'revision', 'required' => true]]
			: ['id' => ['type' => 'string', 'format' => 'identifier128', 'required' => true, 'maxBytes' => 32]];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields,
			'confirmation' => $this === self::DeleteAll ? 'Delete the crash report data? The crash files are removed and the PHP error log is emptied.'
				: 'Delete this file? The PHP error log is emptied instead of removed.'];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?CrashReader $reader = null): array {
		$authorize($store->document());
		$reader ??= new CrashReader();
		try {
			if ($this === self::DeleteAll) {
				return ['deleted' => $reader->deleteAll($values['revision']), 'revision' => $reader->revision()];
			}
			$reader->deleteOne($values['id']);
			return ['deleted' => 1, 'revision' => $reader->revision()];
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'That file cannot be deleted.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
	}
}
