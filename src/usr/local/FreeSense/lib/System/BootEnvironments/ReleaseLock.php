<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

/**
 * The 1.2 one-way rule (`be_locked`): an installed release must not go back to an older release (2.0 to 1.2), because its
 * configuration has been converted. Older builds of the same release stay bootable (that is the rollback after an update). The
 * running environment and environments without a readable version are never locked.
 */
final readonly class ReleaseLock {
	public const string VERSION_FILE = '/etc/version';

	public function __construct(private ?string $runningVersion) {}

	public static function standard(string $file = self::VERSION_FILE): self {
		$text = @file_get_contents($file, length: 129);
		return new self(is_string($text) ? trim($text) : null);
	}

	/** The release (major, minor) of "2.0.0-DEVELOPMENT" or "1.2.0.a.20260101.0100"; null when it is not a version. @return ?array{int,int} */
	public static function release(?string $version): ?array {
		return $version !== null && preg_match('/\A\s*(\d+)\.(\d+)(?:\D|\z)/', $version, $match) === 1 ? [(int)$match[1], (int)$match[2]] : null;
	}

	/** Whether this environment holds an older release than the running system. */
	public function locks(BootEnvironment $environment, ?string $version): bool {
		if ($environment->activeNow) {
			return false;
		}
		$be = self::release($version);
		$running = self::release($this->runningVersion);
		return $be !== null && $running !== null && $be < $running;
	}

	/** Why the environment cannot be activated, or null. */
	public function refusal(BootEnvironment $environment, ?string $version): ?string {
		return $this->locks($environment, $version)
			? sprintf('Boot environment %s holds an older release (%s). An installed release cannot go back to an older one.', $environment->name, (string)$version)
			: null;
	}
}
