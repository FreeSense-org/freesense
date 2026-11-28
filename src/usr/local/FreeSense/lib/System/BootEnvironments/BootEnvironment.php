<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

/** One row of `bectl list`: a ZFS boot environment and where it is active. */
final readonly class BootEnvironment {
	public function __construct(public string $name, public bool $activeNow, public bool $activeReboot, public bool $activeOnce,
		public ?string $mountpoint, public string $space, public string $created, public ?string $nickname) {}

	/** Whether any boot, now or later, uses this environment. */
	public function inUse(): bool {
		return $this->activeNow || $this->activeReboot || $this->activeOnce;
	}

	/** The size in bytes of the space column ("1.21G", "120K", "0"), or null when bectl printed something else. */
	public function spaceBytes(): ?int {
		if (preg_match('/\A([0-9]+(?:\.[0-9]+)?)([BKMGTPE]?)\z/', $this->space, $match) !== 1) {
			return null;
		}
		return (int)round((float)$match[1] * (1024 ** strpos('BKMGTPE', $match[2] === '' ? 'B' : $match[2])));
	}

	/** The creation time as a Unix time, or null when the column does not hold a date. */
	public function createdAt(): ?int {
		$time = strtotime($this->created);
		return $time === false ? null : $time;
	}
}
