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
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\PrivateServiceState;
use InvalidArgumentException;
use RuntimeException;

/** Services > DHCP Server, Apply Changes (1.2): start, reconcile or stop the server for the saved settings and mappings. */
final readonly class LanDhcpApplyForm implements SystemCommand {
	public const string OPERATION = 'applyDhcp';

	public function path(): string {
		return '/api/v1/services/dhcp/lan/apply';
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
		$state = new PrivateServiceState(getenv('FREESENSE_DHCP4_DIR') ?: '/var/db/freesense-dhcp4');
		try {
			return $state->exclusive(static fn(): array => $store->withLockedDocument(static function (DOMDocument $doc) use ($authorize, $state): array {
				$authorize($doc);
				$server = new ServerService($state);
				$settings = ServerConfig::fromDocument($doc, (new SnapshotCollector())->collect());
				if ($settings === null) {
					$server->stop();
					return ['state' => 'stopped', 'message' => 'The DHCP server is stopped.'];
				}
				$server->apply($settings);
				return ['state' => 'running', 'message' => 'The changes have been applied successfully.'];
			}));
		} catch (InvalidArgumentException | RuntimeException $error) {
			throw new FormError(503, 'dhcp_apply_failed', $error->getMessage());
		}
	}
}
