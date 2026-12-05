<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Misc;

use Closure;
use FreeSense\System\CommandOutput;
use RuntimeException;

/**
 * Carries out a RamDisks plan: mounts the RAM disks at boot and restores the saved state, saves the state of a backup set
 * (periodically and at shutdown). The saved archives live in a private directory on disk, one per set, replaced atomically.
 * A failed command stops the boot step with its own message; nothing here throws past the rc script, which must not stop the boot.
 */
final readonly class RamDiskService {
	public const string STORE = '/cf/conf/ramdisk';

	/**
	 * @param Closure(list<string>):int $run runs one command, returns its exit status
	 * @param Closure():list<string> $tmpfsMounts the mount points that already are tmpfs
	 * @param Closure(string):list<string> $directories directories (absolute) matching a glob pattern
	 */
	public function __construct(private Closure $run, private Closure $tmpfsMounts, private Closure $directories, private string $store = self::STORE) {}

	public static function standard(): self {
		return new self(
			static fn(array $argv): int => CommandOutput::read($argv, 65536)->exitCode,
			static function (): array {
				$mounts = [];
				foreach (explode("\n", CommandOutput::read(['/sbin/mount', '-p', '-t', 'tmpfs'], 65536)->stdout) as $line) {
					$columns = preg_split('/\s+/', trim($line));
					if (is_array($columns) && isset($columns[1])) $mounts[] = $columns[1];
				}
				return $mounts;
			},
			static fn(string $pattern): array => array_values(array_filter(glob($pattern, GLOB_ONLYDIR) ?: [], static fn(string $path): bool => !is_link($path))));
	}

	/** @return list<string> what happened, one line each */
	public function boot(RamDisks $disks): array {
		if (!$disks->enabled) return ['The RAM disks are off.'];
		$persistent = array_values(array_filter(
			[...($this->directories)('/var/db/pkg'), ...($this->directories)('/var/db/freesense*')],
			static fn(string $directory): bool => !RamDisks::inSet($directory)));
		$lines = [];
		foreach ($disks->mountPlan($persistent, ($this->tmpfsMounts)()) as $command) {
			if (($this->run)($command) !== 0) throw new RuntimeException('The RAM disks could not be set up: ' . basename($command[0]) . ' failed.');
		}
		$lines[] = 'RAM disks: /tmp ' . $disks->tmpMib . ' MiB, /var ' . $disks->varMib . ' MiB.';
		foreach (array_keys(RamDisks::SETS) as $set) {
			$archive = $this->archive($set);
			if (is_file($archive) && ($this->run)(['/usr/bin/tar', '-xpf', $archive, '-C', '/']) !== 0) $lines[] = "The saved $set state could not be restored.";
		}
		return $lines;
	}

	/**
	 * Save the state of each named set that has something to save. The caller picks the sets: the ones due this hour, or at shutdown every configured one.
	 * @param list<string> $sets
	 * @return list<string> the sets saved
	 */
	public function save(RamDisks $disks, array $sets): array {
		if (!$disks->enabled) return [];
		if (!is_dir($this->store) && !@mkdir($this->store, 0700, true) && !is_dir($this->store)) throw new RuntimeException('The RAM disk store cannot be created.');
		chmod($this->store, 0700);
		$saved = [];
		foreach ($sets as $set) {
			if (!isset(RamDisks::SETS[$set])) continue;
			$present = array_values(array_filter(RamDisks::SETS[$set]['paths'], static fn(string $path): bool => is_dir('/' . $path)));
			if ($present === []) continue;
			$temp = $this->archive($set) . '.new';
			if (($this->run)(['/usr/bin/tar', '-czpf', $temp, '-C', '/', ...$present]) !== 0 || !chmod($temp, 0600) || !rename($temp, $this->archive($set))) {
				@unlink($temp);
				throw new RuntimeException("The $set state could not be saved.");
			}
			$saved[] = $set;
		}
		return $saved;
	}

	public function archive(string $set): string {
		return $this->store . '/' . $set . '.tgz';
	}
}
