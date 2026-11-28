<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Update;

use FreeSense\System\BootEnvironments\BootEnvironmentProperties;
use FreeSense\System\BootEnvironments\BootEnvironmentService;
use FreeSense\System\Zfs\StorageUsage;
use FreeSense\System\Zfs\ZfsPools;
use RuntimeException;

/**
 * The reads behind the dashboard ZFS and Storage widgets (1.2 `GET /status/zfs` and the disks and swap of `GET /status/system`):
 * the pools with health, capacity, fragmentation, scan and device errors plus the boot environment in use, and the file system
 * and swap usage. Both are read-only and need the system status grant.
 */
final class ZfsStatusView {
	public const string PATH = '/api/v1/status/zfs';
	public const string STORAGE_PATH = '/api/v1/status/storage';

	public static function descriptor(string $path): array {
		return ['path' => $path, 'encoding' => 'json', 'fields' => (object)[]];
	}

	/** @return array<string,mixed> */
	public static function zfs(?ZfsPools $pools = null, ?BootEnvironmentService $environments = null, ?BootEnvironmentProperties $properties = null): array {
		$list = ($pools ?? ZfsPools::standard())->pools();
		if ($list === null) {
			return ['zfs_active' => false, 'pools' => [], 'boot_environment' => null];
		}
		$bootEnvironment = ['supported' => false, 'count' => 0, 'current' => null, 'pending' => false];
		try {
			$rows = ($environments ?? BootEnvironmentService::standard())->environments();
		} catch (RuntimeException) {
			$rows = null;
		}
		if ($rows !== null) {
			$bootEnvironment['supported'] = true;
			$bootEnvironment['count'] = count($rows);
			foreach ($rows as $row) {
				if ($row->activeNow) {
					$bootEnvironment['current'] = $row->name;
					$bootEnvironment['pending'] = (($properties ?? BootEnvironmentProperties::standard())->of($row->name)['health'] ?? '') === 'pending';
				}
			}
		}
		return ['zfs_active' => true, 'generated_at' => gmdate(DATE_ATOM), 'pools' => $list, 'boot_environment' => $bootEnvironment];
	}

	/** @return array<string,mixed> */
	public static function storage(?StorageUsage $usage = null): array {
		return ($usage ?? StorageUsage::standard())->read();
	}
}
