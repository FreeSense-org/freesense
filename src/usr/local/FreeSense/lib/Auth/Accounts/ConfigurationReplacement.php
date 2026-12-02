<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

use Closure;
use FreeSense\Config\ConfigurationHistory;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Nic\NicSettingsService;
use FreeSense\System\SetupGuide\SetupGuideMarker;

/**
 * The one way a whole configuration replaces the running one (WebUI and CLI import, CLI, console and USB restore). On the
 * appliance's own configuration the system accounts follow in the same step (AccountService::replaceConfiguration). A
 * configuration directory anywhere else, a build or test host included, never touches the accounts of the machine.
 */
final readonly class ConfigurationReplacement {
	private const string APPLIANCE = '/cf/conf/freesense';

	public function __construct(private ConfigurationStore $store, private ?AccountService $accounts = null) {}

	public static function standard(ConfigurationStore $store): self {
		return new self($store, self::appliance($store) ? new AccountService($store, new AccountOs()) : null);
	}

	public static function appliance(ConfigurationStore $store): bool {
		return PHP_OS === 'FreeBSD' && realpath($store->directory) === realpath(self::APPLIANCE);
	}

	/**
	 * @param Closure(string, ConfigurationHistory): string $next the new configuration text from the current one
	 * @param ?Closure(): void $beforeCommit what must exist once the new configuration is in place
	 * @return list<string> warnings
	 * @throws AccountsNotApplied
	 */
	public function replace(Closure $next, ?Closure $beforeCommit = null): array {
		// A replaced configuration is a configured one: the first-run Setup Guide no longer opens by itself. This runs once the new
		// text is accepted; a caller that leaves the system unconfigured (factory reset) marks it again in its own step.
		$marker = new SetupGuideMarker($this->store->directory);
		$beforeCommit = static function () use ($marker, $beforeCommit): void {
			$marker->clear();
			if ($beforeCommit !== null) $beforeCommit();
		};
		if ($this->accounts !== null) {
			$warnings = $this->accounts->replaceConfiguration($next, $beforeCommit);
			if (self::appliance($this->store)) {
				try {
					if (NicSettingsService::standard($this->store)->applySaved()) {
						$warnings[] = 'NIC loader settings changed. Restart to apply them.';
					}
				} catch (\RuntimeException $error) {
					$warnings[] = 'Configuration saved, but NIC settings could not be applied. Check Interfaces > NIC Settings.';
					syslog(LOG_ERR, 'FreeSense NIC settings after configuration replacement: ' . $error->getMessage());
				}
			}
			return $warnings;
		}
		return $this->store->exchange(static function (string $current, ConfigurationHistory $history, Closure $commit) use ($next, $beforeCommit): array {
			$xml = $next($current, $history);
			$beforeCommit();
			$commit($xml);
			return [];
		});
	}
}
