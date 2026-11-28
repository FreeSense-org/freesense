<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use Closure;
use FreeSense\Config\ConfigLineage;
use FreeSense\System\CommandOutput;
use FreeSense\System\MountedDisks;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/*
 * Finds configuration files of earlier installations on the machine's own disks, UFS and ZFS, so a reinstall can start from
 * them. Everything is read-only: file systems mount read-only without execute or set-user-id, pools import read-only under a
 * temporary root, and every command runs as an argument list without a shell. Mounts are always given back.
 */
final class ConfigRecovery {
	public const int MAXIMUM_BYTES = 16 * 1024 * 1024;
	private const string DISK = '/\A(?:da|ada|nda|vtbd|mmcsd)[0-9]{1,3}\z/D';
	private const string PARTITION = '/\A(?:da|ada|nda|vtbd|mmcsd)[0-9]{1,3}[sp][0-9]{1,3}[a-z]?\z/D';
	private const string POOL = '/\A[A-Za-z][A-Za-z0-9_.:-]{0,63}\z/D';
	private const string DATASET = '/\A[A-Za-z][A-Za-z0-9_.:-]{0,63}(?:\/[A-Za-z0-9_.:-]{1,64}){0,6}\z/D';
	/** Where an installation keeps config.xml, relative to the mounted file system. */
	private const array PATHS = ['cf/conf/freesense/config.xml', 'conf/freesense/config.xml', 'freesense/config.xml', 'cf/conf/config.xml', 'conf/config.xml', 'config.xml'];

	/** @param ?Closure(list<string>): array{0: int, 1: string} $run tests supply canned answers */
	public function __construct(private readonly ?Closure $run = null, private readonly string $temporary = '/tmp', private readonly SystemFacts $facts = new SystemInfo()) {}

	/**
	 * @return list<array{source: string, path: string, xml: string, product: string, version: string, usable: bool, note: string}>
	 */
	public function scan(): array {
		$found = [];
		$busy = $this->busy();
		$zfs = false;
		foreach (preg_split('/\s+/', trim((string)$this->facts->sysctlOrNull('kern.disks'))) ?: [] as $disk) {
			if (preg_match(self::DISK, $disk) !== 1 || isset($busy[$disk])) {
				continue;
			}
			$zfs = true;
			foreach ($this->partitions($disk) as $device) {
				$type = strtolower(trim($this->output(['/usr/sbin/fstyp', $device])));
				if (str_starts_with($type, 'ufs')) {
					array_push($found, ...$this->fromUfs($device));
				}
			}
		}
		// fstyp does not recognise ZFS members everywhere; zpool lists importable pools from their labels, once however many disks hold them.
		return $zfs ? [...$found, ...$this->fromZfs()] : $found;
	}

	/** @return list<array<string, mixed>> */
	private function fromUfs(string $device): array {
		$directory = $this->directory();
		[$code] = $this->execute(['/sbin/mount', '-t', 'ufs', '-o', 'ro,noexec,nosuid', $device, $directory]);
		if ($code !== 0) {
			@rmdir($directory);
			return [];
		}
		try {
			return $this->candidates($directory, basename($device) . ' (UFS)');
		} finally {
			if ($this->execute(['/sbin/umount', $directory])[0] !== 0) {
				$this->execute(['/sbin/umount', '-f', $directory]);
			}
			@rmdir($directory);
		}
	}

	/** @return list<array<string, mixed>> pools are imported read-only and exported again before returning */
	private function fromZfs(): array {
		$listing = $this->output(['/sbin/zpool', 'import', '-d', '/dev']);
		$found = [];
		$done = [];
		foreach (preg_split('/\R/', $listing) ?: [] as $line) {
			if (preg_match('/^\s*pool:\s*(\S+)\s*$/', $line, $m) !== 1 || preg_match(self::POOL, $m[1]) !== 1 || isset($done[$m[1]])) {
				continue;
			}
			$done[$m[1]] = true;
			$found = [...$found, ...$this->fromPool($m[1])];
		}
		return $found;
	}

	/** @return list<array<string, mixed>> */
	private function fromPool(string $pool): array {
		$root = $this->directory();
		[$code] = $this->execute(['/sbin/zpool', 'import', '-N', '-f', '-o', 'readonly=on', '-R', $root, $pool]);
		if ($code !== 0) {
			@rmdir($root);
			return [];
		}
		$found = [];
		try {
			foreach (explode("\n", $this->output(['/sbin/zfs', 'list', '-H', '-o', 'name', '-t', 'filesystem', '-r', $pool])) as $dataset) {
				$dataset = trim($dataset);
				if (preg_match(self::DATASET, $dataset) !== 1 || !preg_match('#/ROOT/[^/]+(?:/cf)?\z#', $dataset)) {
					continue;
				}
				[$mounted] = $this->execute(['/sbin/zfs', 'mount', '-o', 'ro,noexec,nosuid', $dataset]);
				if ($mounted === 0) {
					$mountpoint = trim($this->output(['/sbin/zfs', 'get', '-H', '-o', 'value', 'mountpoint', $dataset]));
					// With an alternate root ZFS reports the mount point already under that root; anything else is not ours to read.
					if ($mountpoint !== $root && !str_starts_with($mountpoint, rtrim($root, '/') . '/')) {
						continue;
					}
					array_push($found, ...$this->candidates($mountpoint, $pool . ' (ZFS ' . preg_replace('#/cf\z#', '', substr($dataset, strlen($pool) + 6)) . ')'));
				}
			}
		} finally {
			$this->execute(['/sbin/zpool', 'export', '-f', $pool]);
			@rmdir($root);
		}
		return $found;
	}

	/** @return list<array<string, mixed>> */
	private function candidates(string $directory, string $source): array {
		$found = [];
		foreach (self::PATHS as $relative) {
			$file = $directory . '/' . $relative;
			if (!is_file($file) || is_link($file) || ($size = filesize($file)) === false || $size === 0 || $size > self::MAXIMUM_BYTES) {
				continue;
			}
			$xml = file_get_contents($file);
			if ($xml === false) {
				continue;
			}
			$lineage = ConfigLineage::detect($xml);
			if ($lineage['product'] !== 'unknown') {
				$found[] = ['source' => $source, 'path' => $relative, 'xml' => $xml] + $lineage;
			}
		}
		return $found;
	}

	/** @return list<string> */
	private function partitions(string $disk): array {
		$devices = [];
		foreach (explode("\n", $this->output(['/sbin/gpart', 'show', '-p', $disk])) as $line) {
			if (preg_match('/\s(' . preg_quote($disk, '/') . '[sp][0-9]{1,3}[a-z]?)\s/', $line, $m) === 1 && preg_match(self::PARTITION, $m[1]) === 1) {
				$devices[] = '/dev/' . $m[1];
			}
		}
		return $devices;
	}

	/** @return array<string, true> disks that hold a mounted file system, such as the installer medium */
	private function busy(): array {
		return MountedDisks::find(fn(array $argv): string => $this->output($argv));
	}

	private function directory(): string {
		$directory = rtrim($this->temporary, '/') . '/fs-recover-' . bin2hex(random_bytes(6));
		if (!mkdir($directory, 0700)) {
			throw new RuntimeException('Cannot prepare a place to mount the old disk.');
		}
		return $directory;
	}

	/** @param list<string> $argv */
	private function output(array $argv): string {
		return $this->execute($argv)[1];
	}

	/** @param list<string> $argv @return array{0: int, 1: string} */
	private function execute(array $argv): array {
		if ($this->run !== null) {
			return ($this->run)($argv);
		}
		$result = CommandOutput::read($argv, 1 << 16);
		return [$result->exitCode, $result->stdout];
	}
}
