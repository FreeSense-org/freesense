<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use InvalidArgumentException;
use SensitiveParameter;

/*
 * What the administrator asked for: which disks, how to boot them and which file system to put on them.
 * The 1.2 installer's ZFS options are all here: pool type (stripe, mirror, striped mirrors, raidz1 to raidz3), pool name,
 * 4 KiB sectors, GELI disk encryption, swap size, mirrored swap, encrypted swap and the partition scheme (UEFI, BIOS or both).
 * UFS can additionally be mirrored with gmirror.
 */
final readonly class StorageRequest {
	/** How the running machine booted: the console and loader names depend on it. */
	public const array FIRMWARE = ['uefi', 'bios'];
	/** How the disks boot: one firmware, or both (a hybrid GPT with an EFI and a BIOS boot partition, for disks that move between machines). */
	public const array BOOT_SCHEMES = ['uefi', 'bios', 'both'];
	public const array FILESYSTEMS = ['ufs', 'zfs'];
	public const array ZFS_LAYOUTS = ['stripe', 'mirror', 'raid10', 'raidz1', 'raidz2', 'raidz3'];
	public const array UFS_LAYOUTS = ['stripe', 'mirror'];
	/** Fewest disks each ZFS layout accepts (raid10 also needs an even number). */
	public const array ZFS_MINIMUM_DISKS = ['stripe' => 1, 'mirror' => 2, 'raid10' => 4, 'raidz1' => 3, 'raidz2' => 4, 'raidz3' => 5];
	public const int MINIMUM_DISK_BYTES = 8 * 1024 ** 3;
	public const int MAXIMUM_DISKS = 16;
	public const int MAXIMUM_SWAP_MEBIBYTES = 65536;
	public const int DEFAULT_ESP_MEBIBYTES = 260;
	public const int MINIMUM_ESP_MEBIBYTES = 64;
	public const int MAXIMUM_ESP_MEBIBYTES = 2048;
	public const int MINIMUM_PASSPHRASE_BYTES = 8;
	public const int MAXIMUM_PASSPHRASE_BYTES = 128;
	private const string DEVICE = '/\A(?:da|ada|nvd|nda|vtbd|mmcsd|md)[0-9]{1,3}\z/D';
	private const string POOL = '/\A[A-Za-z][A-Za-z0-9_.-]{0,30}\z/D';
	private const array RESERVED_POOLS = ['mirror', 'raidz', 'raidz1', 'raidz2', 'raidz3', 'spare', 'log', 'cache', 'draid'];

	/**
	 * @param array<string, int> $disks device name => size in bytes, in the order they are used
	 * @param bool $encrypt GELI under the ZFS pool, asked for at every boot by the loader
	 * @param ?string $passphrase the GELI passphrase (printable ASCII: the loader asks before any keyboard layout is loaded)
	 * @param bool $encryptSwap swap under a one-time GELI key (the standard `.eli` fstab suffix)
	 * @param bool $mirrorSwap swap on every disk, joined with gmirror (needs two disks and swap)
	 * @param bool $force4k pool created with 4 KiB sectors (ashift=12), which the 1.2 installer did by default
	 * @param int $espMebibytes size of the EFI system partition
	 */
	public function __construct(
		public array $disks,
		public string $firmware = 'uefi',
		public string $filesystem = 'ufs',
		public string $layout = 'stripe',
		public int $swapMebibytes = 0,
		public string $pool = 'zroot',
		public bool $encrypt = false,
		#[SensitiveParameter] public ?string $passphrase = null,
		public bool $encryptSwap = false,
		public bool $mirrorSwap = false,
		public bool $force4k = true,
		public int $espMebibytes = self::DEFAULT_ESP_MEBIBYTES,
	) {
		if (!in_array($firmware, self::BOOT_SCHEMES, true)) {
			throw new InvalidArgumentException('Firmware must be uefi, bios or both.');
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
		if ($espMebibytes < self::MINIMUM_ESP_MEBIBYTES || $espMebibytes > self::MAXIMUM_ESP_MEBIBYTES) {
			throw new InvalidArgumentException('The EFI partition is ' . self::MINIMUM_ESP_MEBIBYTES . ' to ' . self::MAXIMUM_ESP_MEBIBYTES . ' MiB.');
		}
		if (($encryptSwap || $mirrorSwap) && $swapMebibytes === 0) {
			throw new InvalidArgumentException('Encrypted or mirrored swap needs a swap size.');
		}
		if ($mirrorSwap && count($disks) < 2) {
			throw new InvalidArgumentException('Mirrored swap needs at least two disks.');
		}
		if ($encrypt) {
			if ($filesystem !== 'zfs') {
				throw new InvalidArgumentException('Disk encryption is available with ZFS only.');
			}
			if ($passphrase === null || strlen($passphrase) < self::MINIMUM_PASSPHRASE_BYTES || strlen($passphrase) > self::MAXIMUM_PASSPHRASE_BYTES
				|| preg_match('/\A[\x20-\x7e]+\z/D', $passphrase) !== 1) {
				throw new InvalidArgumentException('The disk passphrase is ' . self::MINIMUM_PASSPHRASE_BYTES . ' to ' . self::MAXIMUM_PASSPHRASE_BYTES
					. ' printable ASCII characters.');
			}
		} elseif ($passphrase !== null) {
			throw new InvalidArgumentException('A passphrase belongs to disk encryption.');
		}
		if ($filesystem === 'ufs') {
			if (!in_array($layout, self::UFS_LAYOUTS, true)) {
				throw new InvalidArgumentException('UFS is one disk or a gmirror mirror.');
			}
			if ($layout === 'stripe' && count($disks) !== 1) {
				throw new InvalidArgumentException('UFS without a mirror installs on exactly one disk. Mirror it or use ZFS to combine disks.');
			}
			if ($layout === 'mirror' && count($disks) < 2) {
				throw new InvalidArgumentException('A UFS mirror needs at least two disks.');
			}
			return;
		}
		if (!isset(self::ZFS_MINIMUM_DISKS[$layout])) {
			throw new InvalidArgumentException('Unknown ZFS layout.');
		}
		if (count($disks) < self::ZFS_MINIMUM_DISKS[$layout]) {
			throw new InvalidArgumentException("ZFS $layout needs at least " . self::ZFS_MINIMUM_DISKS[$layout] . ' disks.');
		}
		if ($layout === 'raid10' && count($disks) % 2 !== 0) {
			throw new InvalidArgumentException('ZFS raid10 needs an even number of disks.');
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

	public function efi(): bool {
		return $this->firmware !== 'bios';
	}

	public function bios(): bool {
		return $this->firmware !== 'uefi';
	}

	/** Swap sits on every disk when it is mirrored, else on the first only. */
	public function hasSwapOn(int $n): bool {
		return $this->swapMebibytes > 0 && ($n === 0 || $this->mirrorSwap);
	}
}
