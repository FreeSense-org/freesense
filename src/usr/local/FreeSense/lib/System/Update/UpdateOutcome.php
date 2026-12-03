<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/**
 * What `ReleaseUpdate::apply` / `recover` did. `staged`: a new boot environment holds the release and is set for the next boot
 * only; the running system is unchanged and the restart (the caller's decision, inside the policy window) starts the trial.
 * `installed`: the release was installed into the running system (UFS recovery, no rollback); it is used after a restart.
 * Every release needs a restart to take effect; `kernelChanged` says the manifest marked it `reboot_required`.
 */
final readonly class UpdateOutcome {
	public const string STAGED = 'staged';
	public const string INSTALLED = 'installed';

	public function __construct(public string $status, public string $release, public ?string $bootEnvironment, public bool $kernelChanged) {}

	public function rebootNeeded(): bool {
		return true;
	}
}
