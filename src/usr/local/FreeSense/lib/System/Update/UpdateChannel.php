<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/** The release channels a system can follow. The values are the channel names of the signed release documents. */
enum UpdateChannel: string {
	case Stable = 'stable';
	case Testing = 'testing';
	case Development = 'devel';

	public const self DEFAULT = self::Stable;

	public function label(): string {
		return match ($this) {
			self::Stable => 'Stable',
			self::Testing => 'Testing',
			self::Development => 'Development',
		};
	}

	/** Whether /etc/version names a Development build (2.0.0-DEVELOPMENT, 2.0.0-dev.20261202.28 or the package form 2.0.0.a.20261202.26). */
	public static function developmentBuild(?string $version): bool {
		return $version !== null && preg_match('/-DEVELOPMENT\z|-dev\.\d|\.a\.\d/i', $version) === 1;
	}

	/** The warning the page shows while this channel is selected, or null. */
	public function warning(): ?string {
		return match ($this) {
			self::Stable => null,
			self::Testing =>
				'Testing installs nightly builds of the next Stable patch before it is released. Use it on test systems only. Once that patch is released on Stable, this system can return to the Stable branch.',
			self::Development => 'Development builds are experimental and unsupported. Use them on test systems only.',
		};
	}

	/**
	 * The channel a stored `system/pkg_repo_conf_path` names. The value is a channel name, or the path of its repository
	 * definition (`.../FreeSense-repo-<name>.conf`) as an older system stored it. An unknown value means the default.
	 */
	public static function fromStored(?string $stored, ?string $version = null): self {
		// A system that never saved a branch follows the one of the build it runs: a Development build is not on Stable.
		if (trim((string)$stored) === '' && self::developmentBuild($version)) {
			return self::Development;
		}
		$name = strtolower(basename(str_replace('\\', '/', trim((string)$stored)), '.conf'));
		$name = preg_replace('/\Afreesense-repo-/', '', $name) ?? $name;
		return self::tryFrom($name) ?? self::DEFAULT;
	}
}
