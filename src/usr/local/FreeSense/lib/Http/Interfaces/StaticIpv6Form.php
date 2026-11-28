<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\FormConditions;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\StaticIpv6;
use InvalidArgumentException;

/** Save the static router draft using the same ownership checks as the console. */
final class StaticIpv6Form implements SystemCommand {
	public function path(): string {
		return '/api/v1/interfaces/ipv6';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditStaticIpv6;
	}

	private static function revision(DOMDocument $doc): string {
		$path = new DOMXPath($doc);
		$fields = $path->query('/freesense/*[local-name()="routing6"] | /freesense/gateways/*[local-name()="defaultgw6"]'
			. ' | /freesense/interfaces/*/*[self::if or self::device or self::enable or self::disabled or local-name()="ipaddrv6"'
			. ' or local-name()="subnetv6" or local-name()="upstream6" or local-name()="gatewayv6"'
			. ' or starts-with(local-name(),"track6") or starts-with(local-name(),"dhcp6")]');
		$values = [];
		foreach ($fields as $field) {
			$values[] = [$field->getNodePath(), $field->C14N()];
		}
		return hash('sha256', json_encode($values, JSON_THROW_ON_ERROR));
	}

	public static function draft(DOMDocument $doc): array {
		$settings = StaticIpv6::fromDocument($doc);
		$values = ['revision' => self::revision($doc), 'enabled' => $settings !== null];
		if ($settings !== null) {
			$values += ['lanCidr' => $settings->lan . '/64', 'wanCidr' => $settings->wan . '/64', 'gateway' => $settings->gateway];
		}
		return $values;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = [
			'revision' => ['type' => 'revision', 'required' => true],
			'enabled' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable static IPv6 routing'],
			'lanCidr' => ['type' => 'string', 'format' => 'ipv6Routed64', 'maxBytes' => 49, 'required' => false, 'label' => 'LAN IPv6 address and prefix'],
			'wanCidr' => ['type' => 'string', 'format' => 'ipv6Routed64', 'maxBytes' => 49, 'required' => false, 'label' => 'WAN IPv6 address and prefix'],
			'gateway' => ['type' => 'string', 'format' => 'ipv6', 'maxBytes' => 45, 'required' => false, 'label' => 'WAN IPv6 gateway'],
		];
		$checks = [];
		foreach (['lanCidr', 'wanCidr', 'gateway'] as $name) {
			$checks[] = ['kind' => 'requiredWhen', 'field' => $name, 'other' => 'enabled', 'equals' => true];
			$checks[] = ['kind' => 'forbiddenWhen', 'field' => $name, 'other' => 'enabled', 'equals' => false];
		}
		$checks[] = ['kind' => 'ipv6DistinctLinks', 'field' => 'wanCidr', 'other' => 'lanCidr'];
		$checks[] = ['kind' => 'ipv6GatewayFor', 'field' => 'gateway', 'other' => 'wanCidr'];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields,
			'checks' => FormConditions::register($checks, $fields)];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		return $store->editDocument(function (DOMDocument $doc) use ($values, $authorize): array {
			$authorize($doc);
			if (!hash_equals(self::revision($doc), $values['revision'])) {
				throw new FormError(409, 'revision_conflict', 'IPv6 settings or interface assignments changed. Refresh before saving.');
			}
			try {
				if ($values['enabled']) {
					StaticIpv6::save($doc, $values['lanCidr'], $values['wanCidr'], $values['gateway']);
				} else {
					StaticIpv6::clear($doc);
				}
			} catch (InvalidArgumentException $error) {
				throw FormError::validation($error, $this->schema()['fields'], $error->getMessage());
			}
			return self::draft($doc);
		});
	}
}
