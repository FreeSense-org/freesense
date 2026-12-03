<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/** What the system does when a check finds a release. The values are the `behaviour` setting of the update policy. */
enum UpdateBehaviour: string {
	case Notify = 'notify';
	case Download = 'download';
	case Install = 'install';

	public function label(): string {
		return match ($this) {
			self::Notify => 'Only tell me',
			self::Download => 'Download and wait',
			self::Install => 'Install in the maintenance window',
		};
	}
}
