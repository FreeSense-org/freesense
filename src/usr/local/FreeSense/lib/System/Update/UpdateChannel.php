<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/** The release channels a system can follow. The values are the channel names of the signed channel documents. */
enum UpdateChannel: string {
	case Test = 'test';
	case Development = 'devel';
	case Stable = 'stable';

	public function label(): string {
		return match ($this) {
			self::Test => 'Test',
			self::Development => 'Development',
			self::Stable => 'Stable',
		};
	}

	/** Whether /etc/version names a Development build (2.0.0-DEVELOPMENT, 2.0.0-dev.20261202.28 or the package form 2.0.0.a.20261202.26). */
	public static function developmentBuild(?string $version): bool {
		return $version !== null && preg_match('/-DEVELOPMENT\z|-dev\.\d|\.a\.\d/i', $version) === 1;
	}

	/** The warning the page shows while this channel is selected, or null. */
	public function warning(): ?string {
		return match ($this) {
			self::Test => 'Test builds come from every successful build, before they have been tried. Use them on lab systems only.',
			self::Development => 'Development builds are experimental and unsupported. Use them on test systems only.',
			self::Stable => null,
		};
	}
}
