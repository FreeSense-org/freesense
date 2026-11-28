<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use InvalidArgumentException;

/* What the administrator asked for: which disks, how to boot them and which file system to put on them. */
final readonly class StorageRequest {
	public const array FIRMWARE = ['uefi', 'bios'];
	public const array FILESYSTEMS = ['ufs', 'zfs'];
	public const array ZFS_LAYOUTS = ['stripe', 'mirror', 'raidz1', 'raidz2', 'raidz3'];
	/** Fewest disks each ZFS layout accepts. */
	public const array ZFS_MINIMUM_DISKS = ['stripe' => 1, 'mirror' => 2, 'raidz1' => 3, 'raidz2' => 4, 'raidz3' => 5];
	public const int MINIMUM_DISK_BYTES = 8 * 1024 ** 3;
	public const int MAXIMUM_DISKS = 16;
	public const int MAXIMUM_SWAP_MEBIBYTES = 65536;
	private const string DEVICE = '/\A(?:da|ada|nvd|nda|vtbd|mmcsd|md)[0-9]{1,3}\z/D';
	private const string POOL = '/\A[A-Za-z][A-Za-z0-9_.-]{0,30}\z/D';
	private const array RESERVED_POOLS = ['mirror', 'raidz', 'raidz1', 'raidz2', 'raidz3', 'spare', 'log', 'cache', 'draid'];

	/** @param array<string, int> $disks device name => size in bytes, in the order they are used */
	public function __construct(
		public array $disks,
		public string $firmware = 'uefi',
		public string $filesystem = 'ufs',
		public string $layout = 'stripe',
		public int $swapMebibytes = 0,
		public string $pool = 'zroot',
	) {
		if (!in_array($firmware, self::FIRMWARE, true)) {
			throw new InvalidArgumentException('Firmware must be uefi or bios.');
		}
		if (!in_array($filesystem, self::FILESYSTEMS, true)) {
			throw new InvalidArgumentException('File system must be ufs or zfs.');
		}
		if ($disks === [] || count($disks) > self::MAXIMUM_DISKS) {
			throw new InvalidArgumentException('Choose between one and ' . self::MAXIMUM_DISKS . ' disks.');
		}
		foreach ($disks as $name => $bytes) {
			if (!is_string($name) || preg_match(self::DEVICE, $name) !== 1) {
				throw new InvalidArgumentException('Unsupported disk name.');
			}
			if (!is_int($bytes) || $bytes < self::MINIMUM_DISK_BYTES) {
				throw new InvalidArgumentException("Disk $name is smaller than 8 GiB.");
			}
		}
		if ($swapMebibytes < 0 || $swapMebibytes > self::MAXIMUM_SWAP_MEBIBYTES) {
			throw new InvalidArgumentException('Swap size is out of range.');
		}
		if ($filesystem === 'ufs') {
			// UFS has no software RAID here: one disk, one root file system.
			if (count($disks) !== 1 || $layout !== 'stripe') {
				throw new InvalidArgumentException('UFS installs on exactly one disk. Use ZFS to combine disks.');
			}
			return;
		}
		if (!isset(self::ZFS_MINIMUM_DISKS[$layout])) {
			throw new InvalidArgumentException('Unknown ZFS layout.');
		}
		if (count($disks) < self::ZFS_MINIMUM_DISKS[$layout]) {
			throw new InvalidArgumentException("ZFS $layout needs at least " . self::ZFS_MINIMUM_DISKS[$layout] . ' disks.');
		}
		if (preg_match(self::POOL, $pool) !== 1 || in_array(strtolower($pool), self::RESERVED_POOLS, true)
			|| preg_match('/\Ac[0-9]/D', $pool) === 1) {
			throw new InvalidArgumentException('Unsupported pool name.');
		}
	}

	/** @return list<string> */
	public function deviceNames(): array {
		return array_keys($this->disks);
	}
}
