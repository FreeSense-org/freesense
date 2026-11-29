<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use Closure;
use DomainException;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;
use FreeSense\System\Update\SystemUpdate;
use FreeSense\System\Update\UfsConfirmationRequired;
use FreeSense\System\Update\UpdateSettings;
use RuntimeException;

/** Console option 13, "Update from console": the same check and update job as System > Update, with typed confirmations. */
final readonly class UpdateScreen {
	public const string CONFIRM = 'UPDATE';
	public const string WITHOUT_ROLLBACK = 'UPDATE WITHOUT ROLLBACK';
	private const int WAIT_SECONDS = 3600;

	/** @param Closure(string): void $progress @param Closure(): void $pause waits between job polls */
	public function __construct(private SystemUpdate $update, private UpdateSettings $settings, private BootEnvironmentSettings $environments,
		private Closure $progress, private ?Closure $pause = null) {}

	public function run(Closure $ask): string {
		try {
			($this->progress)('Checking the FreeSense repositories for updates...');
			$this->update->check();
			if ($this->wait() !== 'succeeded') {
				return 'The update check failed. Check the connection and DNS, then try again.';
			}
			$state = $this->update->state($this->settings);
			if ($state['reasons'] !== []) {
				return implode("\n", $state['reasons']);
			}
			if ($state['upToDate']) {
				return 'The system is up to date (' . ($state['installedVersion'] ?? 'unknown version') . ').';
			}
			$summary = 'Installed ' . ($state['installedVersion'] ?? 'unknown') . ', available ' . ($state['availableVersion'] ?? 'unknown') . ".\n"
				. ($state['rebootAfter'] ? "The firewall reboots to finish this update.\n" : '');
			if ($ask($summary . 'Type ' . self::CONFIRM . ' to install. Anything else cancels.') !== self::CONFIRM) {
				return 'Update cancelled.';
			}
			try {
				$this->update->start($this->settings, false, $this->environments);
			} catch (UfsConfirmationRequired $required) {
				if ($ask($required->getMessage() . "\nType " . self::WITHOUT_ROLLBACK . ' to continue. Anything else cancels.') !== self::WITHOUT_ROLLBACK) {
					return 'Update cancelled.';
				}
				$this->update->start($this->settings, true, $this->environments);
			}
			($this->progress)('Installing the update. Do not power off...');
			$result = $this->wait();
			if ($result !== 'succeeded') {
				return "The update did not finish ($result). Open System > Update in the WebUI for the log.";
			}
			if ($ask("The update is installed.\nType REBOOT to restart now. Anything else leaves the firewall running.") !== 'REBOOT') {
				return 'Update installed. Reboot the firewall to finish.';
			}
			$this->update->reboot();
			return 'Reboot requested.';
		} catch (DomainException | RuntimeException $error) {
			return $error->getMessage();
		}
	}

	private function wait(): string {
		for ($waited = 0; $waited < self::WAIT_SECONDS; $waited += 2) {
			$state = $this->update->job()->status()['state'];
			if ($state !== 'running') {
				return $state;
			}
			$this->pause === null ? sleep(2) : ($this->pause)();
		}
		return 'timed out';
	}
}
