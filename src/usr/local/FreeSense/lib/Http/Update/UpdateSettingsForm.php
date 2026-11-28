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
use FreeSense\System\Update\UpdateChannel;
use FreeSense\System\Update\UpdateChannelCatalog;
use FreeSense\System\Update\UpdateSettings;
use InvalidArgumentException;

/** System > Update > Settings write. Saving stores and validates the settings only; it does not start an update. */
enum UpdateSettingsForm: string implements SystemCommand {
	case Save = 'saveUpdateSettings';

	public const string PAGE = '/system/update/settings';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditUpdateSettings;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json',
			'choiceLabels' => ['fwbranch' => array_column(array_map(static fn(UpdateChannel $c): array => [$c->value, $c->label()],
			UpdateChannel::cases()), 1, 0)],
			'fields' => [
			'revision' => ['type' => 'revision', 'required' => true],
			'fwbranch' => ['type' => 'enum', 'required' => true, 'label' => 'Branch', 'choices' => array_column(UpdateChannel::cases(), 'value')],
			'disablecheck' => ['type' => 'boolean', 'required' => true, 'label' => 'Disable the dashboard auto-update check.'],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		return $this->run($store, $values, $authorize, UpdateChannelCatalog::standard());
	}

	public function run(ConfigurationStore $store, array $values, callable $authorize, UpdateChannelCatalog $catalog): array {
		try {
			return $store->editDocument(function (DOMDocument $document) use ($authorize, $values, $catalog): array {
				$authorize($document);
				$fields = $values;
				unset($fields['revision']);
				return UpdateSettings::replace($document, $values['revision'], $fields, $catalog);
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the update settings.');
		}
	}
}
