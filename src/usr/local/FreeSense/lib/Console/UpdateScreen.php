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
		private Closure $progress, private ?Closure $pause = null, private ConsoleText $text = new ConsoleText()) {}

	public function run(Closure $ask): string {
		$t = $this->text;
		try {
			($this->progress)($t->t('Checking the FreeSense repositories for updates...'));
			$this->update->check($this->settings);
			if ($this->wait() !== 'succeeded') {
				return $t->t('The update check failed. Check the connection and DNS, then try again.');
			}
			$state = $this->update->state($this->settings);
			if ($state['reasons'] !== []) {
				return implode("\n", array_map($t->message(...), $state['reasons']));
			}
			if ($state['upToDate']) {
				return $t->t('The system is up to date ({version}).', ['version' => $state['installedVersion'] ?? $t->t('unknown version')]);
			}
			$summary = $t->t('Installed {installed}, available {available}.', ['installed' => $state['installedVersion'] ?? $t->t('unknown'), 'available' => $state['availableVersion'] ?? $t->t('unknown')]) . "\n"
				. ($state['rebootAfter'] ? $t->t('The firewall reboots to finish this update.') . "\n" : '');
			if ($ask($summary . $t->t('Type {word} to install. Anything else cancels.', ['word' => self::CONFIRM])) !== self::CONFIRM) {
				return $t->t('Update cancelled.');
			}
			try {
				$this->update->start($this->settings, false, $this->environments);
			} catch (UfsConfirmationRequired $required) {
				if ($ask($t->message($required->getMessage()) . "\n" . $t->t('Type {word} to continue. Anything else cancels.', ['word' => self::WITHOUT_ROLLBACK])) !== self::WITHOUT_ROLLBACK) {
					return $t->t('Update cancelled.');
				}
				$this->update->start($this->settings, true, $this->environments);
			}
			($this->progress)($t->t('Installing the update. Do not power off...'));
			$result = $this->wait();
			if ($result !== 'succeeded') {
				return $t->t('The update did not finish ({result}). Open System > Update in the WebUI for the log.', ['result' => $result]);
			}
			if ($ask($t->t('The update is installed.') . "\n" . $t->t('Type {word} to restart now. Anything else leaves the firewall running.', ['word' => 'REBOOT'])) !== 'REBOOT') {
				return $t->t('Update installed. Reboot the firewall to finish.');
			}
			$this->update->reboot();
			return $t->t('Reboot requested.');
		} catch (DomainException | RuntimeException $error) {
			return $t->message($error->getMessage());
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
