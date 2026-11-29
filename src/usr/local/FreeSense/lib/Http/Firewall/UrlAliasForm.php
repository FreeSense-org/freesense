<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Aliases\UrlAlias;
use FreeSense\Firewall\Aliases\UrlAliases;
use FreeSense\Firewall\Aliases\UrlAliasService;
use FreeSense\Firewall\Aliases\UrlTables;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/**
 * Firewall > Aliases > URLs. As in 1.2 an alias is saved only after its lists were downloaded, so a wrong address or an
 * untrusted certificate is reported at once.
 */
enum UrlAliasForm: string implements SystemCommand {
	case Save = 'saveUrlAlias';
	case Remove = 'removeUrlAlias';
	case Update = 'updateUrlAlias';

	public const string CATALOG = '/api/v1/firewall/aliases/urls';

	public function path(): string {
		return self::CATALOG . match ($this) {
			self::Save => '',
			self::Remove => '/remove',
			self::Update => '/update',
		};
	}

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::RemoveAlias : ApiPermission::EditAliases;
	}

	public static function listing(DOMDocument $document, ?UrlTables $tables = null): ManagementResponse {
		$data = UrlAliases::draft($document);
		$tables ??= new UrlTables();
		$status = $tables->status();
		foreach ($data['aliases'] as &$row) {
			$state = $status[$row['name']] ?? null;
			$row['entries'] = $state['entries'] ?? count($row['members']);
			$row['updated'] = ($state['ok'] ?? 0) > 0 ? gmdate('Y-m-d H:i', $state['ok']) . ' UTC' : '';
			$row['error'] = $tables->loadFailed($row['name']) ? UrlAliasService::LOAD_FAILED : ($state['error'] ?? '');
			unset($row['members']);
		}
		return new ManagementResponse(200, ['data' => $data]);
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true],
			'name' => ['type' => 'string', 'required' => true, 'format' => 'aliasName', 'maxBytes' => 31, 'label' => 'Alias name']];
		if ($this === self::Save) {
			$fields['type'] = ['type' => 'enum', 'required' => true, 'label' => 'Type', 'choices' => array_keys(UrlAlias::TYPES)];
			$fields['urls'] = ['type' => 'list', 'required' => true, 'label' => 'URLs', 'unique' => true, 'minItems' => 1,
				'maxItems' => UrlAlias::MAX_URLS, 'items' => ['type' => 'string', 'minBytes' => 8, 'maxBytes' => UrlAlias::MAX_URL_BYTES,
					'format' => 'printableLine']];
			$fields['days'] = ['type' => 'integer', 'required' => false, 'label' => 'Update frequency (days)', 'min' => 1, 'max' => UrlAlias::MAX_DAYS];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($this === self::Save) {
			$schema['choiceLabels'] = ['type' => UrlAlias::TYPES];
			if ($document !== null) $schema['currentRevision'] = UrlAliases::draft($document)['revision'];
		} elseif ($this === self::Remove) {
			$schema['confirmation'] = 'Remove this saved alias?';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		return $this->run($store, $values, $authorize, new UrlAliasService($store));
	}

	public function run(ConfigurationStore $store, array $values, callable $authorize, UrlAliasService $service): array {
		try {
			$document = $store->document();
			$authorize($document);
			if (!hash_equals(UrlAliases::draft($document)['revision'], $values['revision'])) {
				throw new DomainException('Aliases changed.');
			}
			if ($this === self::Update) {
				$result = $service->update(true, $values['name'])[$values['name']] ?? throw new InvalidField('name', 'The selected alias does not exist.');
				return ['message' => $result['error'] === '' ? "Updated: {$result['entries']} entries." : 'Not updated: ' . $result['error']];
			}
			if ($this === self::Remove) {
				return $store->editDocument(static function (DOMDocument $doc) use ($values, $authorize): array {
					$authorize($doc);
					return ['revision' => UrlAliases::remove($doc, $values['revision'], $values['name'])['revision']];
				});
			}
			$days = $values['days'] ?? null;
			$alias = UrlAlias::of($values['name'], $values['type'], $values['urls'], $days);
			try {
				$entries = $service->refresher($document)->download($alias);
			} catch (RuntimeException $error) {
				throw new InvalidField('urls', $error->getMessage());
			}
			if ($alias->ports()) {
				$alias = UrlAlias::of($alias->name, $alias->type, $alias->urls, $days, $entries);
			}
			$result = $store->editDocument(static function (DOMDocument $doc) use ($values, $authorize, $alias): array {
				$authorize($doc);
				return ['revision' => UrlAliases::put($doc, $values['revision'], $alias)['revision']];
			});
			$service->saved($alias, $entries);
			return $result;
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'The saved aliases changed. Refresh before submitting again.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the alias.');
		}
	}
}
