<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use Closure;
use DateTimeImmutable;
use DateTimeZone;
use DomainException;
use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\Packages\PackageJob;
use FreeSense\System\PrivateServiceState;
use RuntimeException;

/**
 * The automatic part of the update policy, run by cron every few minutes (`freesense-update-check cron`). Each run decides from
 * the policy, the clock and the last state; it never needs the cron entry to change when the policy does.
 *
 * 1. A check is due when the latest scheduled slot (interval, day, time) is newer than the last attempt. The attempt time is
 *    kept in a small private file of its own, so a failing network is retried at the next slot and not every run.
 * 2. After a check (or on a later run) a release the last check offered is installed only when the policy installs automatically
 *    (behaviour `install`, or `security_auto` and the release is a security release), the clock is inside the maintenance
 *    window, and no package operation is running.
 * 3. The system restarts only right after this run installed a release that waits for a restart, and only while the clock is still
 *    inside the window. A restart that cannot happen then waits for an administrator (the page offers it); a later run never
 *    restarts for a state it did not create, because the updater keeps that state until the first-boot health check passed.
 *
 * Behaviour `download` has no separate step in the updater: it behaves as `notify` until the updater can fetch without installing.
 */
final class UpdateScheduler {
	public const string DIRECTORY = '/var/db/freesense-update-check';
	private const string ATTEMPT = 'attempt';

	/** The outcomes of a run, for the log and the tests. */
	public const string OFF = 'off';
	public const string BUSY = 'busy';
	public const string WAITING = 'waiting';
	public const string CHECKED = 'checked';
	public const string CHECK_FAILED = 'check-failed';
	public const string INSTALLED = 'installed';
	public const string INSTALL_FAILED = 'install-failed';
	public const string RESTARTED = 'restarted';
	public const string NOTHING = 'nothing';

	/**
	 * @param Closure():DateTimeImmutable $clock the device time
	 * @param Closure():bool $busy whether a package or update operation is running
	 * @param Closure():void $restart restart the appliance
	 * @param Closure(string):void $log
	 * @param Closure():?int $lastAttempt Unix time of the last scheduled check attempt
	 * @param Closure(int):void $rememberAttempt
	 */
	public function __construct(private UpdateRunner $runner, private Closure $clock, private Closure $busy, private Closure $restart,
		private Closure $log, private Closure $lastAttempt, private Closure $rememberAttempt) {}

	/** @param DateTimeZone $zone the zone of the firewall (`DeviceTimezone`): the times of the policy are times of day there */
	public static function standard(UpdateRunner $runner, DateTimeZone $zone): self {
		$state = static fn(): PrivateServiceState => new PrivateServiceState(self::DIRECTORY);
		return new self($runner, static fn(): DateTimeImmutable => new DateTimeImmutable('now', $zone),
			static fn(): bool => PackageJob::standard()->status()['state'] === 'running',
			static function (): void { CommandOutput::read(['/sbin/shutdown', '-r', 'now'], 10); },
			static function (string $line): void { openlog('freesense-update-check', LOG_PID, LOG_DAEMON); syslog(LOG_NOTICE, $line); closelog(); },
			static function () use ($state): ?int {
				$text = PrivateFile::read($state()->directory . '/' . self::ATTEMPT, 32);
				return $text !== null && preg_match('/\A[0-9]{1,12}\z/', trim($text)) === 1 ? (int)trim($text) : null;
			},
			static function (int $time) use ($state): void { PrivateFile::replace($state()->directory . '/' . self::ATTEMPT, $time . "\n"); });
	}

	/** The policy of the stored configuration, then one run, never two at once. */
	public static function runStandard(UpdateRunner $runner, UpdatePolicy $policy, DateTimeZone $zone): string {
		$lock = new PrivateServiceState(self::DIRECTORY);
		try {
			return $lock->exclusive(static fn(): string => self::standard($runner, $zone)->run($policy), false);
		} catch (RuntimeException $error) {
			// The one failure that is not an error: another run still holds the lock.
			if (str_starts_with($error->getMessage(), 'Another service operation')) {
				return self::BUSY;
			}
			throw $error;
		}
	}

	/** One run for `$policy`; returns what happened (one of the constants). */
	public function run(UpdatePolicy $policy): string {
		$now = ($this->clock)();
		if ($policy->checkDisabled()) {
			return self::OFF;
		}
		$outcome = self::NOTHING;
		$slot = $policy->lastCheckSlot($now);
		$attempt = ($this->lastAttempt)();
		if ($slot !== null && ($attempt === null || $attempt < $slot->getTimestamp())) {
			if (($this->busy)()) {
				return self::BUSY;
			}
			// The attempt is recorded first: a check that fails or hangs is retried at the next slot.
			($this->rememberAttempt)($now->getTimestamp());
			try {
				$status = $this->runner->check();
				$this->note('Update check: ' . ($status->offered !== null ? 'release ' . $status->offered . ' is offered.'
					: ($status->refusal ?? 'no newer release.')));
				$outcome = self::CHECKED;
			} catch (DomainException | RuntimeException $error) {
				$this->note('Update check failed: ' . $error->getMessage());
				return self::CHECK_FAILED;
			}
		}
		return $this->afterCheck($policy, $outcome);
	}

	private function afterCheck(UpdatePolicy $policy, string $outcome): string {
		$status = $this->runner->status();
		if (!$status->installable() || !$policy->installsAutomatically($status->security)) {
			return $outcome;
		}
		return $this->install($policy, $status);
	}

	private function install(UpdatePolicy $policy, UpdateStatus $status): string {
		if (!$policy->inWindow(($this->clock)())) {
			return self::WAITING;
		}
		if (($this->busy)()) {
			return self::BUSY;
		}
		$this->note('Installing release ' . $status->offered . ' in the maintenance window.');
		try {
			$after = $this->runner->apply();
		} catch (DomainException | RuntimeException $error) {
			$this->note('Automatic update failed: ' . $error->getMessage());
			return self::INSTALL_FAILED;
		}
		$this->note('Release ' . $status->offered . ' is installed.');
		return $this->restartIfWaiting($policy, self::INSTALLED, $after);
	}

	/** Restart when an installed release waits for it and the window is still open; never otherwise. */
	private function restartIfWaiting(UpdatePolicy $policy, string $outcome, ?UpdateStatus $installed = null): string {
		if ($installed === null || !$installed->rebootPending) {
			return $outcome;
		}
		if (!$policy->inWindow(($this->clock)()) || ($this->busy)()) {
			$this->note('A restart is needed and waits for an administrator.');
			return $outcome;
		}
		$this->note('Restarting to finish the update.');
		($this->restart)();
		return self::RESTARTED;
	}

	private function note(string $line): void {
		($this->log)($line);
	}
}
