<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use Closure;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\FilterLog\FilterLogRotation;
use FreeSense\Firewall\FilterLog\FilterLogService;
use FreeSense\System\LocalAdministrator;
use InvalidArgumentException;
use RuntimeException;

/** Dispatch an authorized command to an explicitly supported service owner. */
final readonly class ServiceControlForm implements SystemCommand {
	public const string OPERATION = 'controlService';
	private const string PATH = '/api/v1/status/services/action';

	private Closure $control;

	public function __construct(?Closure $control = null) {
		$this->control = $control ?? self::controlFilterLog(...);
	}

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::ControlService;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json', 'confirmation' => 'Perform this service action?',
			'fields' => [
				'service' => ['type' => 'enum', 'label' => 'Service', 'required' => true, 'choices' => ['filterlog']],
				'action' => ['type' => 'enum', 'label' => 'Action', 'required' => true, 'choices' => ['start', 'stop', 'restart']],
			]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		if (($values['service'] ?? null) !== 'filterlog' || !in_array($values['action'] ?? null, ['start', 'stop', 'restart'], true)) {
			throw new FormError(422, 'invalid_fields', 'Select an available service action.');
		}
		return $store->withLockedDocument(function (DOMDocument $doc) use ($authorize, $values): array {
			$authorize($doc);
			try {
				$running = ($this->control)($doc, $values['action']);
				if ($running !== ($values['action'] !== 'stop')) {
					throw new RuntimeException('Service state did not match the requested action.');
				}
			} catch (RuntimeException|InvalidArgumentException) {
				throw new FormError(503, 'service_unavailable', 'The firewall log collector could not complete the service action.');
			}
			return ['service' => 'filterlog', 'state' => $running ? 'running' : 'stopped'];
		});
	}

	private static function controlFilterLog(DOMDocument $doc, string $action): bool {
		LocalAdministrator::requireFreeBsd();
		$owner = new FilterLogService();
		if ($action !== 'stop') {
			FilterLogRotation::synchronize($doc);
		}
		if ($action !== 'start') {
			$owner->stop();
		}
		if ($action !== 'stop') {
			$owner->start();
		}
		return $owner->running();
	}
}
