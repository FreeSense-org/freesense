<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Http\Backup;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationHistory;
use FreeSense\Config\ConfigurationStore;

final readonly class ConfigurationBackupRetentionForm implements SystemCommand {
	public function path(): string {
		return '/api/v1/diagnostics/configuration-history/retention';
	}

	public function permission(): ApiPermission {
		return ApiPermission::RestoreConfigurationHistory;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method'=>'PUT', 'path'=>$this->path(), 'encoding'=>'json', 'fields'=>[
			'revision'=>['type'=>'revision', 'required'=>true],
			'limit'=>['type'=>'integer', 'required'=>false, 'min'=>0, 'max'=>ConfigurationHistory::MAX_LIMIT],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$limit = $values['limit'] ?? null;
		try {
			$store->setBackupRetention($limit, $values['revision'], $authorize);
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
		return ['limit' => $limit, 'effectiveLimit' => $limit ?? ConfigurationHistory::DEFAULT_LIMIT];
	}
}
