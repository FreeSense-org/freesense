<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\SetupGuide;

use FreeSense\Config\PrivateFile;

/**
 * "This system has not been through the Setup Guide" (1.2 `trigger_initial_wizard`). A fresh installation and a factory reset
 * leave the mark; finishing or skipping the guide removes it. It is a file beside the configuration, so a restored or imported
 * configuration never brings it back.
 */
final readonly class SetupGuideMarker {
	public const string FILE = 'setup-guide-pending';

	public function __construct(private string $directory) {}

	public function pending(): bool {
		return is_file($this->path());
	}

	public function mark(): void {
		PrivateFile::replace($this->path(), "pending\n");
	}

	public function clear(): void {
		if (is_file($this->path()) && !unlink($this->path())) {
			throw new \RuntimeException('The Setup Guide mark could not be removed.');
		}
	}

	private function path(): string {
		return $this->directory . '/' . self::FILE;
	}
}
