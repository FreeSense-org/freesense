<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Gateways\GatewayGroupActivation;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Routing\StaticRouteService;
use FreeSense\Network\Routing\StaticRouting;

/**
 * Imported gateways, static routes and gateway groups are drafts until applied. The first start after an import applies
 * them, so that policy routed rules can be compiled; without this they would wait for an Apply in the WebUI.
 */
final class ImportedRouting {
	public static function pending(string $directory): bool {
		clearstatcache(true, $directory . '/' . ImportedConfiguration::ROUTING);
		return is_file($directory . '/' . ImportedConfiguration::ROUTING);
	}

	/** True when something was applied; the caller then rebuilds the firewall. Throws and stays pending on failure. */
	public static function activate(ConfigurationStore $store): bool {
		if (!self::pending($store->directory)) {
			return false;
		}
		$store->withLockedDocument(static function (DOMDocument $doc) use ($store): void {
			(new StaticRouteService($store))->apply($doc, StaticRouting::draft($doc)['revision'], 'all');
			if (GatewayGroups::entries($doc) !== []) {
				$groups = new GatewayGroupActivation($store);
				$groups->apply($doc, GatewayGroups::draft($doc)['revision'], $groups->status($doc)['revision']);
			}
		});
		unlink($store->directory . '/' . ImportedConfiguration::ROUTING);
		return true;
	}
}
