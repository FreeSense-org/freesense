<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use DOMDocument;
use DOMElement;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Network\Wireless\WirelessScan;
use FreeSense\Network\Wireless\WirelessSettings;
use RuntimeException;

/** Status > Wireless: scan again for the networks one wireless interface can hear. */
enum WirelessStatusForm: string implements SystemCommand {
	case Rescan = 'rescanWireless';

	public const string PAGE = '/status/wireless';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . '/rescan';
	}

	public function permission(): ApiPermission {
		return ApiPermission::RescanWireless;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => [
			'role' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'assignedRole', 'label' => 'Interface']]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?WirelessScan $scan = null): array {
		if ($scan === null && PHP_OS !== 'FreeBSD') {
			throw new FormError(503, 'service_unavailable', 'Wireless scanning requires FreeBSD.');
		}
		return $store->withLockedDocument(function (DOMDocument $doc) use ($authorize, $values, $scan): array {
			$authorize($doc);
			$role = (string)$values['role'];
			$interface = preg_match('~\A' . InterfaceSettingsForm::ID_PATTERN . '\z~', $role) === 1
				? $doc->getElementsByTagName('interfaces')->item(0)?->getElementsByTagName($role)->item(0) : null;
			if (!$interface instanceof DOMElement || !WirelessSettings::isWireless($doc, $interface)) {
				throw new FormError(422, 'invalid_fields', 'This interface is not wireless.', ['role' => 'This interface is not wireless.']);
			}
			try {
				($scan ?? new WirelessScan())->rescan(WirelessSettings::deviceOf($interface));
			} catch (RuntimeException) {
				throw new FormError(409, 'service_unavailable', 'The scan could not be started now.');
			}
			return ['message' => 'Scanning. The list updates in a few seconds.'];
		});
	}
}
