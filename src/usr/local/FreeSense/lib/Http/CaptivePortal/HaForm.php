<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use FreeSense\Validation\InvalidField;

/**
 * The High Availability tab (backward synchronization from a secondary node). The settings are kept in the 1.2 form; live
 * session synchronization is not available yet.
 */
enum HaForm: string implements SystemCommand {
	case Save = 'saveCaptivePortalHa';

	public const string PAGE = '/services/captive-portal/high-availability';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditCaptivePortalHa;
	}

	public function schema(?DOMDocument $document = null): array {
		$secret = static fn(string $label): array => ['type' => 'string', 'required' => false, 'maxBytes' => 128, 'sensitive' => true, 'label' => $label];
		$fields = PortalChange::identity() + [
			'enablebackwardsync' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable backward sync'],
			'backwardsyncip' => ['type' => 'string', 'required' => true, 'maxBytes' => 45, 'format' => 'ipOrEmpty', 'label' => 'Primary node IP'],
			'backwardsyncuser' => ['type' => 'string', 'required' => true, 'maxBytes' => 64, 'format' => 'printableLine', 'label' => 'Primary node username'],
			'backwardsyncpassword' => $secret('Primary node password'), 'backwardsyncpassword_confirm' => $secret('Confirm password')];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		return PortalChange::save($store, $values, $authorize, static function (DOMDocument $doc, string $zone) use ($values): array {
			$element = PortalConfig::zone($doc, $zone);
			$password = (string)($values['backwardsyncpassword'] ?? '');
			if ($password !== (string)($values['backwardsyncpassword_confirm'] ?? '')) {
				throw new InvalidField('backwardsyncpassword_confirm', 'Password and confirmed password must match.');
			}
			if ($values['enablebackwardsync']) {
				foreach (['backwardsyncip' => 'Primary node IP', 'backwardsyncuser' => 'Primary node username'] as $field => $label) {
					if ($values[$field] === '') throw new InvalidField($field, "The field $label is required.");
				}
				if ($password === '' && PortalConfig::text($element, 'backwardsyncpassword') === '') {
					throw new InvalidField('backwardsyncpassword', 'The field Primary node password is required.');
				}
			}
			PortalConfig::flag($element, 'enablebackwardsync', $values['enablebackwardsync']);
			PortalConfig::set($element, 'backwardsyncip', (string)$values['backwardsyncip']);
			PortalConfig::set($element, 'backwardsyncuser', (string)$values['backwardsyncuser']);
			if ($password !== '') PortalConfig::set($element, 'backwardsyncpassword', $password);
			return [];
		}, 'Settings saved.', false);
	}

	public static function listing(DOMDocument $doc, string $zone): ManagementResponse {
		$element = PortalConfig::zone($doc, $zone);
		return new ManagementResponse(200, ['data' => ['zone' => $zone, 'descr' => PortalConfig::text($element, 'descr'),
			'revision' => PortalConfig::revision($doc, $zone), 'values' => [
				'enablebackwardsync' => PortalConfig::has($element, 'enablebackwardsync'),
				'backwardsyncip' => PortalConfig::text($element, 'backwardsyncip'), 'backwardsyncuser' => PortalConfig::text($element, 'backwardsyncuser')],
			'passwordSet' => PortalConfig::text($element, 'backwardsyncpassword') !== '']]);
	}
}
