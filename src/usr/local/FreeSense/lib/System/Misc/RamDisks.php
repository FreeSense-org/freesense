<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Misc;

use DOMDocument;
use FreeSense\Notifications\ConfigSection;

/**
 * The RAM disk choice of System > Advanced > Miscellaneous as a plan: which file systems become tmpfs, how large, which on-disk
 * directories stay on disk, which state is saved periodically and restored at boot. Pure: the commands it names are carried out by
 * RamDiskService. Sizes are MiB; blank in the configuration means the pinned minimum.
 */
final readonly class RamDisks {
	/** The state a periodic backup keeps, by the element that holds its period in hours: paths relative to `/`. */
	public const array SETS = [
		'rrd' => ['element' => 'rrdbackup', 'paths' => ['var/db/rrd', 'var/db/freesense-gateway-history']],
		'dhcp' => ['element' => 'dhcpbackup', 'paths' => ['var/db/freesense-kea', 'var/db/freesense-dhcp']],
		'logs' => ['element' => 'logsbackup', 'paths' => ['var/log']],
	];
	/** On-disk state that must survive a reboot even with /var in memory (the package database and everything FreeSense keeps in /var/db). */
	public const array PERSISTENT = ['var/db/pkg', 'var/db/freesense'];
	public const string DISK_MOUNT = '/.fs-var-disk';

	/** @param array<string,int> $hours backup period in hours by set name; absent or 0 means no backup */
	public function __construct(public bool $enabled, public int $tmpMib, public int $varMib, public array $hours) {}

	public static function fromDocument(DOMDocument $document): self {
		$system = ConfigSection::find($document, 'system');
		$number = static fn(string $name, int $default, int $max): int => preg_match('/\A[1-9][0-9]{0,8}\z/', trim($system->text($name) ?? '')) === 1
			&& (int)trim($system->text($name)) <= $max ? (int)trim($system->text($name)) : $default;
		$hours = [];
		foreach (self::SETS as $set => $description) {
			$period = $number($description['element'], 0, 24);
			if ($period > 0) $hours[$set] = $period;
		}
		return new self($system->flag('use_mfs_tmpvar'), $number('use_mfs_tmp_size', MiscSettings::MIN_TMP_MIB, MiscSettings::MAX_SIZE_MIB),
			$number('use_mfs_var_size', MiscSettings::MIN_VAR_MIB, MiscSettings::MAX_SIZE_MIB), $hours);
	}

	/**
	 * The commands that put /tmp and /var into memory, in order. /var keeps its present content: the disk copy is mounted aside
	 * (nullfs), copied into the tmpfs, and the persistent directories are mounted back over it from the disk copy.
	 * @param list<string> $persistent absolute directories under /var that stay on disk and exist now
	 * @param list<string> $mounted file system mount points that already are tmpfs
	 * @return list<list<string>>
	 */
	public function mountPlan(array $persistent, array $mounted): array {
		if (!$this->enabled) return [];
		$plan = [];
		if (!in_array('/tmp', $mounted, true)) {
			$plan[] = ['/sbin/mount', '-t', 'tmpfs', '-o', 'size=' . $this->tmpMib . 'm,mode=1777', 'tmpfs', '/tmp'];
		}
		if (!in_array('/var', $mounted, true)) {
			$plan[] = ['/sbin/mount', '-t', 'nullfs', '/var', self::DISK_MOUNT];
			$plan[] = ['/sbin/mount', '-t', 'tmpfs', '-o', 'size=' . $this->varMib . 'm,mode=755', 'tmpfs', '/var'];
			$plan[] = ['/bin/sh', '-c', 'cd "$1" && /usr/bin/tar -cf - --exclude ./run . | /usr/bin/tar -C /var -xpf -', 'copy-var', self::DISK_MOUNT];
			foreach ($persistent as $directory) {
				$plan[] = ['/sbin/mount', '-t', 'nullfs', self::DISK_MOUNT . substr($directory, strlen('/var')), $directory];
			}
		}
		return $plan;
	}

	/** Whether a path lies under a directory of a backup set (those live in memory and are saved, so they are not persistent mounts). */
	public static function inSet(string $directory): bool {
		foreach (self::SETS as $description) {
			foreach ($description['paths'] as $path) {
				if ('/' . $path === $directory) return true;
			}
		}
		return false;
	}

	/**
	 * The backup sets due in the hour of `$now` (hours since the epoch, UTC, divisible by the period). None without the /var RAM disk.
	 * @return list<string>
	 */
	public function due(int $now): array {
		if (!$this->enabled) return [];
		$hour = intdiv($now, 3600);
		return array_keys(array_filter($this->hours, static fn(int $period): bool => $hour % $period === 0));
	}

	/** Every set that has a period, for the save at shutdown. @return list<string> */
	public function configuredSets(): array {
		return $this->enabled ? array_keys($this->hours) : [];
	}
}
