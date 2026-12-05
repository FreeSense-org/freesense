<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\Dhcp4ClientControl;
use InvalidArgumentException;
use RuntimeException;

/** The pinned Status > Interfaces "Release" and "Renew" of one DHCPv4 interface (interface page and status). */
enum Dhcp4ClientForm: string implements SystemCommand {
	case Renew = 'renewDhcp4Client';
	case Release = 'releaseDhcp4Client';

	public const string PATH = '/api/v1/interfaces/dhcp4';

	public function path(): string {
		return self::PATH . ($this === self::Renew ? '/renew' : '/release');
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditWanSettings;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => [
			'role' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'assignedRole', 'label' => 'Interface']]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?Dhcp4ClientControl $control = null): array {
		try {
			return $store->withLockedDocument(function (DOMDocument $doc) use ($authorize, $values, $control): array {
				$authorize($doc);
				if ($control === null && PHP_OS !== 'FreeBSD') {
					throw new FormError(503, 'service_unavailable', 'The DHCP client requires FreeBSD.');
				}
				$control ??= new Dhcp4ClientControl();
				return ['message' => $this === self::Renew ? $control->renew($doc, $values['role']) : $control->release($doc, $values['role'])];
			});
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidArgumentException) {
			throw new FormError(422, 'invalid_fields', 'This interface does not use DHCP.', ['role' => 'This interface does not use DHCP.']);
		} catch (RuntimeException) {
			throw new FormError(409, 'service_unavailable', 'The DHCP client could not do this now.');
		}
	}
}
