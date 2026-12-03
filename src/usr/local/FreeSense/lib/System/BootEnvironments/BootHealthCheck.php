<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

use Closure;
use FreeSense\Notifications\Severity;
use RuntimeException;
use Throwable;

/**
 * The first-boot check of an updated boot environment (1.2 `freesense_be_health`). It runs once after every boot:
 * - The running environment is `health=pending` (it was activated for this boot only by the update): the probe must pass three
 *   times in a row within `verifydeadline` seconds. Then the environment is activated for every boot and marked healthy. If it does
 *   not pass, it is marked failed and, when `automatic_rollback` is on and a rollback environment exists that was not tried before,
 *   that environment is activated and the system restarts into it. With `automatic_rollback` off the environment is confirmed
 *   without waiting, as 1.2 did.
 * - Another environment is still `pending` although no boot will use it any more: its first boot never got as far as this check
 *   (the loader returned to the old environment), so it is marked failed.
 * Each failure raises one notice in the bell.
 */
final readonly class BootHealthCheck {
	public const string PAGE = '/system/boot-environments';
	public const int INTERVAL = 20;
	public const int PASSES = 3;

	/**
	 * @param Closure():list<string> $probe the reasons the system is not healthy right now (empty when it is)
	 * @param Closure(int):void $sleep
	 * @param Closure():int $clock
	 * @param Closure():void $reboot
	 * @param Closure(Severity,string,string):void $notify
	 * @param ?Closure(bool,string,string):void $record the update state file: (confirmed, environment, reason) once a staged release is decided
	 */
	public function __construct(private BootEnvironmentService $service, private BootEnvironmentProperties $properties, private Closure $probe,
		private Closure $sleep, private Closure $clock, private Closure $reboot, private Closure $notify, private int $interval = self::INTERVAL,
		private ?Closure $record = null) {}

	/** @return string what happened: not-zfs, nothing-pending, confirmed, confirmed-unchecked, rolled-back or failed */
	public function run(BootEnvironmentSettings $settings): string {
		$list = $this->service->environments();
		if ($list === null) {
			return 'not-zfs';
		}
		$properties = $this->properties->all();
		$running = null;
		foreach ($list as $environment) {
			if ($environment->activeNow) {
				$running = $environment;
			} elseif (($properties[$environment->name]['health'] ?? '') === 'pending' && !$environment->activeOnce) {
				$this->abandoned($environment->name);
			}
		}
		if ($running === null || ($properties[$running->name]['health'] ?? '') !== 'pending') {
			return 'nothing-pending';
		}
		$name = $running->name;
		$meta = $properties[$name];
		if (!$settings->automaticRollback) {
			$this->confirm($name);
			return 'confirmed-unchecked';
		}
		$deadline = preg_match('/\A[0-9]{1,4}\z/', $meta['verifydeadline'] ?? '') === 1 ? (int)$meta['verifydeadline'] : $settings->healthTimeout;
		$deadline = min(BootEnvironmentSettings::TIMEOUT_MAX, max(BootEnvironmentSettings::TIMEOUT_MIN, $deadline));
		$start = ($this->clock)();
		$passes = 0;
		$reasons = [];
		while (true) {
			$reasons = ($this->probe)();
			$passes = $reasons === [] ? $passes + 1 : 0;
			if ($passes >= self::PASSES) {
				$this->confirm($name);
				return 'confirmed';
			}
			if (($this->clock)() - $start + $this->interval > $deadline) {
				break;
			}
			($this->sleep)($this->interval);
		}
		$reason = $reasons === [] ? 'The health check did not pass three times in a row in time.' : implode(' ', $reasons);
		$this->properties->set($name, 'health', 'failed');
		$this->decided(false, $name, $reason);
		$rollback = $meta['rollback'] ?? '';
		$target = null;
		foreach ($list as $environment) {
			$target = $environment->name === $rollback && $rollback !== $name ? $environment : $target;
		}
		if ($target === null || ($meta['rollbackattempted'] ?? '') === 'yes') {
			$this->announce($name, Severity::Error, "Boot environment $name failed its health check",
				"The first boot of boot environment $name did not pass its health check within $deadline seconds: $reason No automatic rollback was possible; check the system and activate another boot environment if needed.");
			return 'failed';
		}
		$this->properties->set($name, 'rollbackattempted', 'yes');
		$this->service->activate($target->name, BootEnvironmentService::ACTIVATE_NEXT);
		$this->announce($name, Severity::Error, "Update rolled back to boot environment {$target->name}",
			"The first boot of boot environment $name did not pass its health check within $deadline seconds: $reason The system restarts into {$target->name}.");
		($this->reboot)();
		return 'rolled-back';
	}

	private function decided(bool $confirmed, string $name, string $reason): void {
		if ($this->record !== null) {
			try {
				($this->record)($confirmed, $name, $reason);
			} catch (Throwable) {
				// The environment's own properties carry the result; the state file catches up at the next check.
			}
		}
	}

	private function confirm(string $name): void {
		$this->service->activate($name, BootEnvironmentService::ACTIVATE_NEXT);
		$this->decided(true, $name, '');
		$this->properties->set($name, 'health', 'healthy');
		$this->properties->set($name, 'lastboot', gmdate('Y-m-d\TH:i:s\Z', ($this->clock)()));
		try {
			$this->properties->clear($name, 'rollback');
		} catch (RuntimeException) {
			// A rollback target left behind is harmless: health is no longer pending.
		}
	}

	private function abandoned(string $name): void {
		try {
			$this->properties->set($name, 'health', 'failed');
			$this->decided(false, $name, 'The updated boot environment never reached its health check.');
			$this->announce($name, Severity::Error, "Boot environment $name did not start",
				"The updated boot environment $name was used for one boot but never reached its health check, so the system returned to the previous boot environment.");
		} catch (Throwable) {
			// The page still shows it as pending; the next boot tries again.
		}
	}

	private function announce(string $name, Severity $severity, string $subject, string $body): void {
		if (($this->properties->of($name)['announced'] ?? '') === 'yes') {
			return;
		}
		($this->notify)($severity, $subject, $body);
		try {
			$this->properties->set($name, 'announced', 'yes');
		} catch (RuntimeException) {
			// At worst the notice repeats after the next boot.
		}
	}
}
