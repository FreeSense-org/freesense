<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Routing;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Gateways\DynamicGatewaySettings;
use FreeSense\Network\Gateways\GatewayMonitorSettings;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * System > Routing > Gateways: edit the monitor settings of a built-in gateway (the WAN's own static one, WAN_DHCP6, OPT1_SLAAC,
 * WAN_6RD, ...), as the pinned system_gateways_edit.php did for these gateways (address and interface come from the interface;
 * monitor, thresholds, timing, flags and description are editable). Stored as the 1.2 `gateway_item` (DynamicGatewaySettings).
 * The monitor follows at its next refresh; nothing needs an apply.
 */
enum DynamicGatewayForm: string implements SystemCommand {
	case Save = 'saveDynamicGateway';

	public const string PATH = '/api/v1/routing/gateways/dynamic';

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::WriteGateway;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true],
			'name' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'label' => 'Name'],
			'description' => ['type' => 'string', 'required' => false, 'maxBytes' => 200, 'label' => 'Description']]
			+ GatewayMonitorSettings::schema();
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields, 'checks' => GatewayMonitorSettings::checks()];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($values, $authorize): array {
				$authorize($doc);
				if (!hash_equals(StaticRouting::draft($doc)['revision'], $values['revision'])) {
					throw new DomainException('The gateways changed. Refresh before saving.');
				}
				$gateway = null;
				foreach (RoutingLinks::fromDocument($doc)->defaults as $row) {
					if ($row['name'] === $values['name']) {
						$gateway = $row;
					}
				}
				if ($gateway === null) {
					throw new InvalidField('name', 'Choose a built-in gateway that is present now.');
				}
				$description = trim((string)($values['description'] ?? ''));
				if (preg_match('/[\x00-\x1f\x7f]/', $description) === 1) {
					throw new InvalidField('description', 'Control characters are not allowed.');
				}
				$settings = GatewayMonitorSettings::row(array_diff_key($values, ['revision' => 1, 'name' => 1, 'description' => 1]), $gateway['address']);
				if (($gateway['dynamic'] ?? false) === true) {
					DynamicGatewaySettings::save($doc, $gateway['name'], $gateway['role'], $settings, $description, str_contains($gateway['address'], ':') ? 6 : 4);
				} else {
					DynamicGatewaySettings::saveWan($doc, $gateway['address'], $settings, $description);
				}
				return ['name' => $gateway['name'], 'message' => 'Saved the monitoring of ' . $gateway['name'] . '.'];
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the gateway monitoring settings.');
		}
	}
}
