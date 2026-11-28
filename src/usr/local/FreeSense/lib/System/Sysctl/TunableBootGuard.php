<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Sysctl;

use FreeSense\Config\PrivateFile;

/**
 * The recovery path for a custom tunable that makes the system unusable. Boot writes a marker before it applies custom
 * tunables and removes it afterwards; a marker still present at the next boot means the last attempt never finished, so custom
 * tunables are skipped. An administrator can also create or remove `skip-custom-tunables` from the console
 * (`freesense-sysctl disable-custom`), or set `freesense_sysctl_custom="NO"` in rc.conf.
 */
final readonly class TunableBootGuard {
	public const string ADMINISTRATOR = 'skip-custom-tunables';
	public const string UNFINISHED = 'sysctl-boot.pending';

	public function __construct(private string $directory) {}

	/** Why custom tunables are skipped at boot, or null when they are applied. */
	public function skipReason(): ?string {
		if (is_file($this->directory . '/' . self::ADMINISTRATOR)) {
			return 'Custom tunables are switched off for boot (skip-custom-tunables).';
		}
		if (is_file($this->directory . '/' . self::UNFINISHED)) {
			return 'The previous boot did not finish applying custom tunables, so they were skipped.';
		}
		return null;
	}

	public function begin(): void {
		PrivateFile::replace($this->directory . '/' . self::UNFINISHED, gmdate('c') . "\n");
	}

	public function finish(): void {
		$this->remove(self::UNFINISHED);
	}

	public function disable(): void {
		PrivateFile::replace($this->directory . '/' . self::ADMINISTRATOR, gmdate('c') . "\n");
	}

	public function enable(): void {
		$this->remove(self::ADMINISTRATOR);
		$this->remove(self::UNFINISHED);
	}

	private function remove(string $file): void {
		$path = $this->directory . '/' . $file;
		if (is_file($path)) {
			unlink($path);
		}
	}
}
