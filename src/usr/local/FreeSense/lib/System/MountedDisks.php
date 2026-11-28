<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\System;

/*
 * Which disks are in use by the running system. A mounted file system may be named by a label (gpt/rootfs), a partition or a
 * ZFS dataset, so mounts are mapped back to their disks through `geom label status` and, for ZFS, `zpool status -P`.
 * Tools that look at other disks use this to leave the running system's own disks alone.
 */
final class MountedDisks {
	private const string DISK = '/\A((?:da|ada|nvd|nda|vtbd|mmcsd|cd)[0-9]{1,3})/';

	/** @param \Closure(list<string>): string $output runs a command and returns what it printed @return array<string, true> disk names */
	public static function find(\Closure $output): array {
		$busy = [];
		$labels = [];
		foreach (explode("\n", $output(['/sbin/geom', 'label', 'status', '-s'])) as $line) {
			$fields = preg_split('/\s+/', trim($line));
			if (isset($fields[2])) {
				$labels[$fields[0]] = $fields[2];
			}
		}
		foreach (explode("\n", $output(['/sbin/mount', '-p'])) as $line) {
			if (preg_match('#\A/dev/(\S+)#', $line, $m) === 1) {
				$provider = $labels[$m[1]] ?? $m[1];
				if (preg_match(self::DISK, $provider, $d) === 1) {
					$busy[$d[1]] = true;
				}
			}
		}
		// Disks of the pools that are imported: the root pool of a ZFS installation never shows as a /dev mount.
		foreach (explode("\n", $output(['/sbin/zpool', 'status', '-P'])) as $line) {
			if (preg_match('#/dev/(\S+)#', $line, $m) === 1) {
				$provider = $labels[$m[1]] ?? $m[1];
				if (preg_match(self::DISK, $provider, $d) === 1) {
					$busy[$d[1]] = true;
				}
			}
		}
		return $busy;
	}
}
