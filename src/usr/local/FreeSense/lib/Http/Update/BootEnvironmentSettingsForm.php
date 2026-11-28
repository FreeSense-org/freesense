<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Update;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;
use InvalidArgumentException;

/** System > Boot Environments > Settings write (1.2 "Upgrade Protection"). Saving stores the settings; the next update uses them. */
enum BootEnvironmentSettingsForm: string implements SystemCommand {
	case Save = 'saveBootEnvironmentSettings';

	public const string PAGE = '/system/boot-environments/settings';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditBootEnvironments;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => [
			'revision' => ['type' => 'revision', 'required' => true],
			'enabled' => ['type' => 'boolean', 'required' => true, 'label' => 'Create boot environments automatically during upgrades'],
			'automatic_rollback' => ['type' => 'boolean', 'required' => true, 'label' => 'Automatically roll back failed first boots'],
			'retention_auto' => ['type' => 'integer', 'required' => true, 'label' => 'Environments to keep', 'min' => BootEnvironmentSettings::RETENTION_MIN,
				'max' => BootEnvironmentSettings::RETENTION_MAX],
			'health_timeout' => ['type' => 'integer', 'required' => true, 'label' => 'Health timeout', 'min' => BootEnvironmentSettings::TIMEOUT_MIN,
				'max' => BootEnvironmentSettings::TIMEOUT_MAX],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $document) use ($authorize, $values): array {
				$authorize($document);
				$fields = $values;
				unset($fields['revision']);
				return BootEnvironmentSettings::replace($document, $values['revision'], $fields);
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the boot environment settings.');
		}
	}
}
