<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\ServerConfig;
use FreeSense\Dhcp\ServerService;
use FreeSense\Dhcp\StaticArp;
use FreeSense\Dhcp\GlobalSettings;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\PrivateServiceState;
use InvalidArgumentException;
use RuntimeException;

/** Services > DHCP Server, Apply Changes (1.2): start, reconcile or stop the one server for all saved interfaces and mappings. */
final readonly class DhcpApplyForm implements SystemCommand {
	public const string OPERATION = 'applyDhcp';

	public function path(): string {
		return DhcpServerForm::API . '/apply';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditDhcp;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => []];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$state = new PrivateServiceState(GlobalSettings::directory());
		try {
			return $state->exclusive(static fn(): array => $store->withLockedDocument(static function (DOMDocument $doc) use ($authorize, $state): array {
				$authorize($doc);
				$server = new ServerService($state);
				(new StaticArp($state->directory . '/static-arp.json'))->require($doc);
				$settings = ServerConfig::fromDocument($doc, (new SnapshotCollector())->collect());
				if ($settings === null) {
					$server->stop();
					return ['state' => 'stopped', 'waiting' => [], 'message' => 'The DHCP server is stopped.'];
				}
				$server->apply($settings);
				return ['state' => 'running', 'waiting' => $settings->waiting, 'message' => $settings->waiting === []
					? 'The changes have been applied successfully.'
					: 'Applied. Interfaces that are not up are not served yet: ' . implode(', ', $settings->waiting) . '.'];
			}));
		} catch (InvalidArgumentException | RuntimeException $error) {
			throw new FormError(503, 'dhcp_apply_failed', $error->getMessage());
		}
	}
}
