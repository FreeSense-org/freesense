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
use FreeSense\Config\ConfigurationStore;
use FreeSense\Notifications\Dispatcher;
use FreeSense\Notifications\Severity;
use Throwable;
use OutOfBoundsException;

final readonly class RestoreConfigurationForm implements SystemCommand {
	public function __construct(private ?Dispatcher $dispatcher = null) {}

	public function path(): string {
		return '/api/v1/diagnostics/configuration-history/restore';
	}

	public function permission(): ApiPermission {
		return ApiPermission::RestoreConfigurationHistory;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method'=>'PUT', 'path'=>$this->path(), 'encoding'=>'json',
			'confirmation'=>'Restore the reviewed network and firewall settings from this revision? Current accounts and credentials will be preserved.',
			'fields'=>[
				'id'=>['type'=>'string', 'format'=>'configurationRevision', 'required'=>true, 'maxBytes'=>20],
				'revision'=>['type'=>'revision', 'required'=>true],
			]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			$result = $store->restoreNetworkBackup($values['id'], $values['revision'], $authorize);
		} catch (DomainException | OutOfBoundsException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
		if (($result['restored'] ?? []) !== []) {
			$this->announce($store, $values['id'], $result['restored']);
		}
		return $result;
	}

	/** The restore is done; telling the administrators about it must never turn it into an error. */
	private function announce(ConfigurationStore $store, string $id, array $sections): void {
		try {
			($this->dispatcher ?? Dispatcher::standard($store))->send(Severity::Warning, 'Configuration restored',
				'The network and firewall settings were restored from the saved configuration ' . $id . '.'
				. ' Sections: ' . implode(', ', array_map('strval', $sections)) . '.',
				'config', '/diagnostics/configuration-history');
		} catch (Throwable) {
			// The inbox or the queue is unavailable; the configuration is already restored.
		}
	}
}
