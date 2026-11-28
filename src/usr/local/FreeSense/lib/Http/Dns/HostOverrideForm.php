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
use FreeSense\Dns\HostOverrideCatalog;
use FreeSense\Dns\HostOverrides;
use InvalidArgumentException;

enum HostOverrideForm: string implements SystemCommand {
	case Create = 'createDnsHostOverride';
	case Edit = 'editDnsHostOverride';
	case Remove = 'removeDnsHostOverride';

	public const string PAGE = '/services/dns/host-overrides';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Create => '', self::Edit => '/edit', self::Remove => '/remove',
		};
	}

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::EditResolver : ApiPermission::EditDnsHost;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this !== self::Create) {
			$fields['id'] = ['type' => 'string', 'format' => 'identifier128', 'maxBytes' => 32, 'required' => true];
		}
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path()];
		if ($this !== self::Remove) {
			$identity = [
				'host' => ['type' => 'string', 'required' => false, 'maxBytes' => 63, 'format' => 'dnsLabel', 'label' => 'Host'],
				'domain' => ['type' => 'string', 'required' => true, 'maxBytes' => 253, 'format' => 'dnsDomain', 'label' => 'Domain'],
				'description' => ['type' => 'string', 'required' => true, 'maxBytes' => 1024, 'format' => 'printableLine', 'label' => 'Description'],
			];
			$schema['checks'] = [['kind' => 'dnsHostDomain', 'field' => 'domain', 'other' => 'host']];
			$fields += $identity + [
				'addresses' => ['type' => 'list', 'required' => true, 'minItems' => 1, 'maxItems' => HostOverrides::MAX_ADDRESSES,
					'unique' => true, 'label' => 'IP Address', 'items' => ['type' => 'string', 'maxBytes' => 45, 'format' => 'ip']],
				'aliases' => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => HostOverrides::MAX_NAMES - 1,
					'label' => 'Additional Names for this Host', 'items' => ['type' => 'record', 'fields' => $identity, 'checks' => $schema['checks']]],
			];
		}
		$schema['fields'] = $fields;
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public static function editor(DOMDocument $doc, string $path): ManagementResponse {
		$draft = HostOverrideCatalog::snapshot($doc);
		$row = null;
		if ($path !== self::PATH . '/edit') {
			$i = array_search(basename($path), array_column($draft['rows'], 'id'), true);
			if ($i === false) {
				return ManagementResponse::error(404, 'not_found', 'The selected host override is unavailable.');
			}
			$row = $draft['rows'][$i];
		}
		return new ManagementResponse(200, ['data' => ['revision' => $draft['revision'], 'row' => $row]]);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values): array {
				$authorize($doc);
				return HostOverrideCatalog::change($doc, $values['revision'], $values['id'] ?? null, $this === self::Remove ? null : $values);
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the host override settings.');
		}
	}
}
