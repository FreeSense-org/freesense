<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/**
 * What the last update check found, as the page, the dashboard and the scheduler read it. The state itself is kept by the release
 * updater; this is the view of it that the policy code needs.
 */
final readonly class UpdateStatus {
	/**
	 * @param ?int $checkedAt Unix time of the last check, or null when none has run
	 * @param ?string $current the build id this system runs
	 * @param ?string $offered the id of the release the channel offers and this system may install, or null
	 * @param ?string $refusal why the check offers nothing although the channel names a release (signature, expiry, rollback), or null
	 * @param bool $security the offered release carries upstream security fixes
	 * @param bool $rebootRequired the offered release needs a restart to take effect
	 * @param bool $rebootPending an installed release waits for a restart
	 * @param ?string $installBlocker why Install now is not possible (nothing offered, no boot environments), or null
	 */
	public function __construct(public ?int $checkedAt = null, public ?string $current = null, public ?string $offered = null, public bool $security = false,
		public ?string $refusal = null, public bool $rebootRequired = false, public bool $rebootPending = false, public ?string $installBlocker = null) {}

	public function installable(): bool {
		return $this->offered !== null && $this->refusal === null && $this->installBlocker === null;
	}

	/** @return array<string,mixed> */
	public function toArray(): array {
		return ['checkedAt' => $this->checkedAt, 'current' => $this->current, 'offered' => $this->offered, 'security' => $this->security,
			'refusal' => $this->refusal, 'rebootRequired' => $this->rebootRequired, 'rebootPending' => $this->rebootPending,
			'installBlocker' => $this->installBlocker];
	}
}
