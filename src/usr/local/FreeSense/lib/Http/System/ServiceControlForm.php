<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\LocalAdministrator;
use FreeSense\System\ServiceCatalog;
use FreeSense\System\ServiceController;
use InvalidArgumentException;
use RuntimeException;

/** Start, stop or restart a catalogued service (Status > Services, the dashboard Services widget, REST) after the grant is rechecked. */
final readonly class ServiceControlForm implements SystemCommand {
	public const string OPERATION = 'controlService';
	private const string PATH = '/api/v1/status/services/action';

	public function __construct(private ?ServiceController $controller = null) {}

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::ControlService;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json', 'confirmation' => 'Perform this service action?',
			'fields' => [
				'confirm' => ['type' => 'boolean', 'required' => true, 'label' => 'Confirm'],
				'service' => ['type' => 'enum', 'label' => 'Service', 'required' => true, 'choices' => ServiceCatalog::ids()],
				'action' => ['type' => 'enum', 'label' => 'Action', 'required' => true, 'choices' => ServiceCatalog::ACTIONS],
			]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		if (($values['confirm'] ?? false) !== true) {
			throw new FormError(422, 'invalid_fields', 'Confirm the action before it runs.', ['confirm' => 'Confirm the action before it runs.']);
		}
		$service = $values['service'] ?? null;
		$action = $values['action'] ?? null;
		if (!is_string($service) || !is_string($action) || !ServiceCatalog::known($service) || !in_array($action, ServiceCatalog::ACTIONS, true)
			|| !in_array($action, ServiceCatalog::describe($service)['actions'], true)) {
			throw new FormError(422, 'invalid_fields', 'Select an available service action.');
		}
		// The grant is checked under the lock; the owner commands take the lock themselves and run without it.
		$store->withLockedDocument(static function (DOMDocument $doc) use ($authorize): void {
			$authorize($doc);
		});
		try {
			if ($this->controller === null) {
				LocalAdministrator::requireFreeBsd();
			}
			$state = ($this->controller ?? new ServiceController())->control($service, $action);
		} catch (RuntimeException|InvalidArgumentException) {
			throw new FormError(503, 'service_unavailable', $action === 'stop'
				? 'The service could not be stopped.'
				: 'The service could not be started. It may be turned off in its settings.');
		}
		return ['service' => $service, 'state' => $state];
	}
}
