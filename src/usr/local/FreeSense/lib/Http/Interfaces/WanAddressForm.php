<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\FormConditions;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\WanAddress;
use InvalidArgumentException;

/* The authenticated WAN editor persists the same next-startup policy as the physical console. */
final readonly class WanAddressForm implements SystemCommand {
	public function __construct(private SnapshotCollector $interfaces = new SnapshotCollector()) {}

	public function path(): string {
		return '/api/v1/interfaces/wan';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditWanSettings;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = [
			'revision' => ['type' => 'revision', 'required' => true],
			'device' => ['type' => 'string', 'minBytes' => 1, 'maxBytes' => 15, 'required' => true, 'label' => 'WAN interface'],
			'mode' => ['type' => 'enum', 'choices' => ['dhcp', 'static'], 'required' => true, 'label' => 'IPv4 mode'],
			'cidr' => ['type' => 'string', 'format' => 'ipv4Cidr', 'maxBytes' => 18, 'required' => false, 'label' => 'IPv4 address and prefix'],
			'gateway' => ['type' => 'string', 'format' => 'ipv4', 'maxBytes' => 15, 'required' => false, 'label' => 'Default gateway'],
		];
		$checks = [];
		foreach (['cidr', 'gateway'] as $name) {
			$checks[] = ['kind' => 'requiredWhen', 'field' => $name, 'other' => 'mode', 'equals' => 'static'];
			$checks[] = ['kind' => 'forbiddenWhen', 'field' => $name, 'other' => 'mode', 'equals' => 'dhcp'];
		}
		$checks[] = ['kind' => 'ipv4GatewayFor', 'field' => 'gateway', 'other' => 'cidr'];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields,
			'checks' => FormConditions::register($checks, $fields)];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($store, $values, $authorize): array {
				$authorize($doc);
				if (!hash_equals(WanAddress::draft($doc)['revision'], $values['revision'])) {
					throw new DomainException('The saved WAN assignment or address changed.');
				}
				$wan = new WanAddress($store, $this->interfaces);
				return $wan->edit($doc, $values['device'], $values['mode'] === 'dhcp' ? 'dhcp' : $values['cidr'], $values['gateway'] ?? null);
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'WAN settings changed. Refresh before saving.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], $error->getMessage());
		}
	}
}
