<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Upnp;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\System\StepFailure;
use FreeSense\System\Upnp\UpnpService;
use FreeSense\System\Upnp\UpnpSettings;
use RuntimeException;

/** "Delete all port maps" of Status > UPnP IGD & PCP. */
enum UpnpMappingsForm: string implements SystemCommand {
	case Delete = 'deleteUpnpMappings';

	public const string PAGE = '/status/upnp';

	public function path(): string {
		return '/api/v1' . self::PAGE . '/delete';
	}

	public function permission(): ApiPermission {
		return ApiPermission::DeleteUpnpMappings;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => []];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?UpnpService $service = null): array {
		$service ??= new UpnpService();
		return $store->withLockedDocument(static function (DOMDocument $document) use ($authorize, $service): array {
			$authorize($document);
			if (!UpnpSettings::fromDocument($document)->enabled) throw new FormError(409, 'disabled', 'UPnP IGD and PCP is turned off.');
			try {
				return ['message' => $service->deleteMappings($document)];
			} catch (RuntimeException $error) {
				throw new FormError(503, 'service_unavailable', $error instanceof StepFailure ? $error->getMessage() : 'The port maps could not be deleted.');
			}
		});
	}
}
