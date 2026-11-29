<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use FreeSense\Config\PrivateFile;

/**
 * What an import leaves beside the configuration: the original file, the report, and a request to build the firewall from the
 * imported rules at the next start instead of restoring the policy confirmed before the import (BootGuard).
 */
final class ImportedConfiguration {
	public const string ORIGINAL = 'imported-1.2.xml';
	public const string REPORT = 'import-report.txt';
	public const string REBUILD = 'firewall-rebuild';
	public const string ROUTING = 'routing-activate';

	/** @param array<string,mixed> $report */
	public static function keep(string $directory, string $original, array $report): void {
		PrivateFile::replace($directory . '/' . self::ORIGINAL, $original);
		PrivateFile::replace($directory . '/' . self::REPORT, implode("\n", self::lines($report)) . "\n");
	}

	public static function requestRebuild(string $directory): void {
		PrivateFile::replace($directory . '/' . self::REBUILD, "imported\n");
		PrivateFile::replace($directory . '/' . self::ROUTING, "imported\n");
	}

	public static function rebuildRequested(string $directory): bool {
		clearstatcache(true, $directory . '/' . self::REBUILD);
		return is_file($directory . '/' . self::REBUILD);
	}

	public static function rebuilt(string $directory): void {
		if (self::rebuildRequested($directory)) {
			unlink($directory . '/' . self::REBUILD);
		}
	}

	/** @param array<string,mixed> $report @return list<string> the report in plain text, one item per line */
	public static function lines(array $report): array {
		$lines = [];
		if (($report['unsupported'] ?? []) !== []) {
			$lines[] = 'FreeSense 2.0 cannot apply the following (' . count($report['unsupported']) . '):';
			foreach ($report['unsupported'] as $item) {
				$lines[] = '  - ' . $item;
			}
		}
		if (($report['required'] ?? []) !== []) {
			$lines[] = 'These must be changed in the 1.2 configuration first; they cannot be left out (' . count($report['required']) . '):';
			foreach ($report['required'] as $item) {
				$lines[] = '  - ' . $item;
			}
		}
		if (($report['warnings'] ?? []) !== []) {
			$lines[] = 'After the import:';
			foreach ($report['warnings'] as $item) {
				$lines[] = '  - ' . $item;
			}
		}
		if (($report['notes'] ?? []) !== []) {
			$lines[] = 'Differences to be aware of:';
			foreach ($report['notes'] as $item) {
				$lines[] = '  - ' . $item;
			}
		}
		return $lines;
	}
}
