<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\FormConditions;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\LanSettings;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

final readonly class LanDhcpForm implements SystemCommand {
	public function path(): string {
		return '/api/v1/services/dhcp/lan';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditDhcp;
	}

	public function schema(?DOMDocument $document = null): array {
		$host = ['type' => 'string', 'format' => 'ipv4Unicast', 'maxBytes' => 15];
		$lifetime = ['type' => 'integer', 'min' => 1, 'max' => 4294967295];
		$fields = [
			'revision' => ['type' => 'revision', 'required' => true],
			'enabled' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable LAN DHCP'],
			'from' => $host + ['required' => false, 'label' => 'First pool address'],
			'to' => $host + ['required' => false, 'label' => 'Last pool address'],
			'routerMode' => ['type' => 'enum', 'required' => false, 'choices' => ['auto', 'none', 'explicit'], 'label' => 'Router option'],
			'gateway' => $host + ['required' => false, 'label' => 'Router IPv4 address'],
			'dns' => ['type' => 'list', 'required' => false, 'items' => $host, 'unique' => true, 'minItems' => 0, 'maxItems' => 4, 'label' => 'DNS servers'],
			'registrationDomain'=>['type'=>'string', 'format'=>'dnsDomain', 'maxBytes'=>253, 'required'=>false, 'label'=>'DNS registration domain'],
			'registrationPolicy'=>['type'=>'enum', 'choices'=>\FreeSense\Dns\DhcpRegistration::POLICIES, 'required'=>false, 'label'=>'Early DNS registration'],
			'defaultLease' => $lifetime + ['required' => false, 'label' => 'Default lease (seconds)'],
			'maxLease' => $lifetime + ['required' => false, 'label' => 'Maximum lease (seconds)'],
		];
		$checks = [
			['kind' => 'ipOrdered', 'field' => 'to', 'other' => 'from'],
			['kind' => 'ordered', 'field' => 'maxLease', 'other' => 'defaultLease'],
			['kind' => 'requiredWhen', 'field' => 'gateway', 'other' => 'routerMode', 'equals' => 'explicit'],
		];
		foreach (['auto', 'none'] as $mode) {
			$checks[] = ['kind' => 'forbiddenWhen', 'field' => 'gateway', 'other' => 'routerMode', 'equals' => $mode];
		}
		foreach (['from', 'to', 'routerMode', 'defaultLease', 'maxLease', 'gateway', 'dns', 'registrationDomain', 'registrationPolicy'] as $field) {
			$checks[] = ['kind' => 'forbiddenWhen', 'field' => $field, 'other' => 'enabled', 'equals' => false];
			if (in_array($field, ['from', 'to', 'routerMode', 'defaultLease', 'maxLease'], true)) {
				$checks[] = ['kind' => 'requiredWhen', 'field' => $field, 'other' => 'enabled', 'equals' => true];
			}
		}
		if ($document !== null) {
			try {
				[$address, $prefix] = InterfaceBinding::forRole($document, 'lan')->configuredStaticIpv4();
				$checks[] = ['kind' => 'ipv4PoolOn', 'field' => 'to', 'other' => 'from', 'cidr' => "$address/$prefix"];
			} catch (InvalidArgumentException) {
				// The operator can still open the form and disable DHCP if the LAN assignment is unavailable.
			}
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields,
			'checks' => FormConditions::register($checks, $fields)];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($authorize, $values): array {
				$authorize($doc);
				return LanSettings::replace($doc, $values);
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'LAN DHCP settings changed. Refresh before saving.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'],
				$error instanceof InvalidField ? 'Check the LAN DHCP settings.' : $error->getMessage());
		}
	}
}
