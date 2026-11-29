<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Diagnostics\SnapshotCollector;

/**
 * Rewrite a running resolver after a setting outside the resolver pages changed what it renders. A stopped resolver stays
 * stopped and reads the setting when it starts. The caller must not hold the configuration lock.
 */
final class ResolverReload {
	public static function standard(): void {
		$service = new ResolverService(getenv('FREESENSE_RESOLVER_DIR') ?: '/var/run/freesense-resolver');
		$store = new ConfigurationStore(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
		$service->exclusive(static function () use ($service, $store): void {
			if (!$service->running()) {
				return;
			}
			$store->withLockedDocument(static function (DOMDocument $doc) use ($service): void {
				$settings = ResolverConfig::fromDocument($doc, (new SnapshotCollector())->collect());
				if ($settings !== null) {
					$service->apply($settings);
				}
			});
		});
	}
}
