<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Backup;

use Closure;
use FreeSense\Auth\Accounts\AccountsNotApplied;
use FreeSense\Config\Backup\BackupArea;
use FreeSense\Config\Backup\ConfigurationRestore;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Notifications\Dispatcher;
use FreeSense\Notifications\Severity;
use FreeSense\System\CommandOutput;
use FreeSense\System\SupervisedDaemon;
use Throwable;

/** What follows a restore from the WebUI (a file, a history revision or a remote backup): notice and restart. */
final readonly class RestoreRunner {
	/** @param ?Closure(): bool $reboot schedules the restart; false when it could not */
	public function __construct(private ConfigurationStore $store, private ?ConfigurationRestore $restore = null,
		private ?Dispatcher $dispatcher = null, private ?Closure $reboot = null) {}

	/**
	 * @param Closure(\DOMDocument): void $authorize
	 * @return array<string,mixed>
	 */
	public function run(string $xml, ?BackupArea $area, bool $reboot, Closure $authorize, string $source): array {
		try {
			$warnings = ($this->restore ?? new ConfigurationRestore($this->store))->restore($xml, $area, $authorize);
		} catch (AccountsNotApplied $failure) {
			throw new FormError(500, 'accounts_not_applied', $failure->getMessage());
		}
		$what = $area === null ? 'The configuration' : 'The ' . $area->label() . ' area of the configuration';
		try {
			($this->dispatcher ?? Dispatcher::standard($this->store))->send(Severity::Warning, 'Configuration restored',
				"$what was restored from $source.", 'config', '/diagnostics/configuration-history');
		} catch (Throwable) {
			// The restore is done; a notification failure never turns it into an error.
		}
		$restarting = false;
		if ($reboot) {
			$restarting = ($this->reboot ?? self::schedule(...))();
			if (!$restarting) {
				$warnings[] = 'The restart could not be scheduled. Reboot the firewall yourself.';
			}
		}
		return ['message' => $restarting ? 'Restored. The firewall is rebooting; the settings are in effect when it is back.'
			: 'Restored. Reboot the firewall to put the settings into effect.', 'rebooting' => $restarting]
			+ ($warnings === [] ? [] : ['warnings' => $warnings]);
	}

	/** daemon(8) detaches, so the answer reaches the browser before the restart begins. */
	private static function schedule(): bool {
		return CommandOutput::read(SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-f', '/bin/sh', '-c',
			'sleep 5; exec /sbin/shutdown -r now']))->exitCode === 0;
	}
}
