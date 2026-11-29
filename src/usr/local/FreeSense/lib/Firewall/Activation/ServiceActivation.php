<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use Throwable;

/**
 * The 1.2 "filter reload" that follows a service save, limited to what the service owns: the confirmed policy is loaded again
 * with the saved rules of that service (ServiceRules). Unapplied firewall edits are not loaded. A policy that cannot be
 * activated is reported; the service settings stay saved.
 */
final class ServiceActivation {
	/**
	 * @param list<string> $parts the ServiceRules parts that were saved
	 * @return ?string null when the firewall runs the saved service rules, else why it does not
	 */
	public static function apply(ConfigurationStore $store, callable $authorize, array $parts, ?PolicyActivation $firewall = null): ?string {
		try {
			($firewall ?? PolicyActivation::forStore($store))->reconcileServices(
				static fn(DOMDocument $doc, SavedCandidate $confirmed): SavedCandidate => ServiceRules::saved($doc, $confirmed, ...$parts),
				Closure::fromCallable($authorize));
			return null;
		} catch (Throwable $error) {
			return $error->getMessage();
		}
	}
}
