<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dns;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\ResolverConfig;
use FreeSense\Dns\ResolverService;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use InvalidArgumentException;
use RuntimeException;

/** Services > DNS Resolver, Apply Changes (1.2): start, reconcile or stop the resolver for the saved settings. */
final readonly class ResolverApplyForm implements SystemCommand {
	public const string OPERATION = 'applyResolver';

	public function path(): string {
		return '/api/v1/services/dns/apply';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditResolver;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => []];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$service = new ResolverService(getenv('FREESENSE_RESOLVER_DIR') ?: '/var/run/freesense-resolver');
		try {
			return $service->exclusive(static fn(): array => $store->withLockedDocument(static function (DOMDocument $doc) use ($authorize, $service): array {
				$authorize($doc);
				$settings = ResolverConfig::fromDocument($doc, (new SnapshotCollector())->collect());
				if ($settings === null) {
					$service->stop();
					return ['state' => 'stopped', 'message' => 'The DNS Resolver is stopped.'];
				}
				$service->apply($settings);
				return ['state' => 'running', 'message' => 'The changes have been applied successfully.'];
			}));
		} catch (InvalidArgumentException | RuntimeException $error) {
			throw new FormError(503, 'resolver_apply_failed', $error->getMessage());
		}
	}
}
