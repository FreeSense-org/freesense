<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Backup;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use OutOfBoundsException;

final readonly class DeleteConfigurationBackupForm implements SystemCommand {
	public function path(): string {
		return '/api/v1/diagnostics/configuration-history/remove';
	}

	public function permission(): ApiPermission {
		return ApiPermission::RestoreConfigurationHistory;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method'=>'PUT', 'path'=>$this->path(), 'encoding'=>'json',
			'confirmation'=>'Permanently delete this previous configuration backup?',
			'fields'=>['id'=>['type'=>'string', 'format'=>'configurationRevision', 'required'=>true, 'maxBytes'=>20]]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			$store->deleteBackup($values['id'], $authorize);
		} catch (OutOfBoundsException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
		return ['deleted'=>$values['id']];
	}
}
