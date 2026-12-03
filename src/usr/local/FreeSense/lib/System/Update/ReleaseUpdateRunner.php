<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use Closure;
use DomainException;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;
use RuntimeException;

/**
 * `UpdateRunner` (what the update policy and the scheduler use) on top of `ReleaseUpdate`. The channel and the boot environment
 * settings come from the configuration at the time of each call. Everything shown is read from the state file the updater keeps.
 */
final readonly class ReleaseUpdateRunner implements UpdateRunner {
	/**
	 * @param Closure():string $channel the channel name of the update policy (test, devel or stable)
	 * @param Closure():BootEnvironmentSettings $settings
	 */
	public function __construct(private ReleaseUpdate $update, private Closure $channel, private Closure $settings) {}

	public function status(): UpdateStatus {
		$state = $this->update->state()->read();
		$check = is_array($state['last_check']) ? $state['last_check'] : null;
		$offered = is_array($check['offered'] ?? null) ? $check['offered'] : null;
		$refusals = is_array($check['refusals'] ?? null) ? array_values(array_filter($check['refusals'], is_string(...))) : [];
		$refusal = $refusals[0] ?? (is_string($check['error'] ?? null) ? $check['error'] : null);
		$pending = is_array($state['trial']);
		$usable = $offered !== null && ($check['up_to_date'] ?? false) !== true && $refusals === [] && $check['error'] === null;
		$blocker = match (true) {
			!$usable => null,
			$pending => ReleaseUpdate::WAITING,
			!$this->update->hasBootEnvironments() => ReleaseUpdate::UFS_REFUSAL,
			!($this->settings)()->enabled => ReleaseUpdate::BOOT_ENVIRONMENTS_OFF,
			default => null,
		};
		return new UpdateStatus(is_int($check['at'] ?? null) ? $check['at'] : null, $this->update->device()->buildId,
			$usable ? (string)$offered['id'] : null, $usable && ($offered['security'] ?? false) === true, $usable ? null : $refusal,
			$usable && ($offered['reboot_required'] ?? false) === true, $pending, $blocker);
	}

	public function check(): UpdateStatus {
		$result = $this->update->check(($this->channel)());
		if ($result->errorCode === UpdateRefused::NETWORK) {
			throw new RuntimeException((string)$result->error);
		}
		return $this->status();
	}

	public function apply(): UpdateStatus {
		$result = $this->update->check(($this->channel)());
		if (!$result->installable() || $result->offered === null) {
			throw new DomainException($result->error ?? $result->refusals[0] ?? ($result->upToDate ? 'The system is up to date.' : 'No release is offered.'));
		}
		$this->update->apply($result->offered, ($this->settings)());
		return $this->status();
	}
}
