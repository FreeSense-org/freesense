<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dns;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\DomainOverrideCatalog;
use FreeSense\Network\LocalAddresses;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

enum DomainOverrideForm: string implements SystemCommand {
	case Create = 'createDnsDomainOverride';
	case Edit = 'editDnsDomainOverride';
	case Remove = 'removeDnsDomainOverride';

	public const string PAGE = '/services/dns/domain-overrides';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) { self::Create => '', self::Edit => '/edit', self::Remove => '/remove' };
	}

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::EditResolver : ApiPermission::EditDnsDomain;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this !== self::Create) {
			$fields['id'] = ['type' => 'string', 'format' => 'identifier128', 'maxBytes' => 32, 'required' => true];
		}
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path()];
		if ($this !== self::Remove) {
			$fields += [
				'domain' => ['type'=>'string', 'format'=>'hostname', 'required'=>true, 'maxBytes'=>254, 'label'=>'Domain'],
				'address' => ['type'=>'string', 'format'=>'dnsUpstream', 'required'=>true, 'maxBytes'=>45, 'label'=>'IP address'],
				'port' => ['type'=>'integer', 'required'=>false, 'min'=>1, 'max'=>65535, 'label'=>'Upstream port'],
				'tls' => ['type'=>'boolean', 'required'=>true, 'label'=>'Use DNS over TLS for this domain'],
				'hostname' => ['type'=>'string', 'format'=>'hostname', 'required'=>false, 'maxBytes'=>254, 'label'=>'TLS certificate hostname'],
				'description' => ['type'=>'string', 'format'=>'printableLine', 'required'=>true, 'maxBytes'=>1024, 'label'=>'Description'],
			];
			$schema['checks'] = [['kind'=>'forbiddenWhen', 'field'=>'hostname', 'other'=>'tls', 'equals'=>false]];
		}
		$schema['fields'] = $fields;
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public static function editor(DOMDocument $doc, string $path): ManagementResponse {
		$draft = DomainOverrideCatalog::snapshot($doc);
		$row = null;
		if ($path !== self::PATH . '/edit') {
			$id = basename($path);
			$index = array_search($id, array_column($draft['rows'], 'id'), true);
			if ($index === false) return ManagementResponse::error(404, 'not_found', 'The selected domain override is unavailable.');
			$row = $draft['rows'][$index];
		}
		return new ManagementResponse(200, ['data' => ['revision' => $draft['revision'], 'row' => $row]]);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values): array {
				$authorize($doc);
				$remove = $this === self::Remove;
				return DomainOverrideCatalog::change($doc, $values['revision'], $values['id'] ?? null, $remove ? null : $values,
					$remove ? [] : LocalAddresses::observed());
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			if ($this === self::Remove && $error instanceof InvalidField) {
				throw new FormError(422, 'invalid_fields', $error->getMessage());
			}
			throw FormError::validation($error, $this->schema()['fields'], 'Check the domain override settings.');
		}
	}
}
