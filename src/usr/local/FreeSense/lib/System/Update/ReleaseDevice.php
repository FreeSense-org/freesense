<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\Packages\PackageCatalog;
use RuntimeException;

/**
 * What the update decision needs to know about this device: the build id it runs (`/etc/version`) and the version of its updater.
 * The updater is the System package, `FreeSense-system`; its version is the numeric start of the package version (the port
 * revision, epoch and development suffix do not count). Unknown reads as 0, which no `minimum_updater` accepts.
 */
final readonly class ReleaseDevice {
	public function __construct(public ?string $buildId, public string $updaterVersion) {}

	/** @param Closure(list<string>,int,?array<string,string>):CommandOutput $command */
	public static function standard(?Closure $command = null, ?PackageCatalog $catalog = null, ?UpdateChannelCatalog $channels = null): self {
		$command ??= CommandOutput::read(...);
		$catalog ??= PackageCatalog::standard();
		$version = '0';
		try {
			$answer = $command($catalog->argv(['query', '%v', SystemUpdate::PACKAGE], false), 4096, PackageCatalog::environment());
			if ($answer->exitCode === 0 && preg_match('/\A[0-9]+(?:\.[0-9]+){0,3}/', trim($answer->stdout), $match) === 1) {
				$version = $match[0];
			}
		} catch (RuntimeException) {
			// Not installed from a repository (a development tree): the version stays unknown.
		}
		return new self(($channels ?? UpdateChannelCatalog::standard())->version(), $version);
	}
}
