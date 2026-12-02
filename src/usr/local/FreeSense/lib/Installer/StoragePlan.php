<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

/* The complete, ordered storage work for one request: partition, format, mount, make bootable, unmount. Pure data. */
final readonly class StoragePlan {
	private const string EFI_SIZE = '260m';
	private const string BOOT_SIZE = '512k';

	/**
	 * @param list<InstallStep> $prepare  before packages are extracted: partitions, file systems, mounts
	 * @param list<InstallStep> $finalize after packages are extracted: boot code, EFI loader copies
	 * @param list<InstallStep> $teardown unmount or export so the disks can be removed
	 * @param array<string, string> $loader entries for /boot/loader.conf
	 * @param array<string, string> $rc entries for /etc/rc.conf
	 */
	public function __construct(
		public string $root,
		public array $prepare,
		public array $finalize,
		public array $teardown,
		public string $fstab,
		public array $loader,
		public array $rc,
		public string $rootSpec,
	) {}

	public static function for(StorageRequest $request, string $root = '/mnt'): self {
		if (preg_match('#\A(?:/[A-Za-z0-9_.-]+)+\z#D', $root) !== 1 || str_contains($root, '..')) {
			throw new \InvalidArgumentException('The target root must be an absolute path.');
		}
		$zfs = $request->filesystem === 'zfs';
		$uefi = $request->firmware === 'uefi';
		$prepare = [];
		$finalize = [];
		$esp = [];
		$rootPart = [];
		foreach ($request->deviceNames() as $n => $disk) {
			// Partition devices exist as soon as gpart adds them. Label nodes appear a moment later, so steps use these.
			$index = 1;
			$prepare[] = new InstallStep("Clear any old partition table on $disk", ['gpart', 'destroy', '-F', $disk], true);
			$prepare[] = new InstallStep("Create a GPT on $disk", ['gpart', 'create', '-s', 'gpt', $disk]);
			if ($uefi) {
				$esp[$n] = "/dev/{$disk}p$index";
				$index++;
				$prepare[] = new InstallStep("Add the EFI partition on $disk", ['gpart', 'add', '-t', 'efi', '-a', '1m', '-s', self::EFI_SIZE, '-l', "efiboot$n", $disk]);
				$prepare[] = new InstallStep("Format the EFI partition on $disk", ['newfs_msdos', '-F', '32', '-c', '1', '-L', 'EFISYS' . $n, $esp[$n]]);
			} else {
				$index++;
				$prepare[] = new InstallStep("Add the BIOS boot partition on $disk", ['gpart', 'add', '-t', 'freebsd-boot', '-a', '4k', '-s', self::BOOT_SIZE, '-l', "gptboot$n", $disk]);
			}
			if ($n === 0 && $request->swapMebibytes > 0) {
				$index++;
				$prepare[] = new InstallStep('Add the swap partition', ['gpart', 'add', '-t', 'freebsd-swap', '-a', '1m', '-s', $request->swapMebibytes . 'm', '-l', 'swap0', $disk]);
			}
			$rootPart[$n] = "/dev/{$disk}p$index";
			if ($zfs) {
				$prepare[] = new InstallStep("Add the ZFS partition on $disk", ['gpart', 'add', '-t', 'freebsd-zfs', '-a', '1m', '-l', "zfs$n", $disk]);
				$prepare[] = new InstallStep("Clear old ZFS labels on $disk", ['zpool', 'labelclear', '-f', $rootPart[$n]], true);
			} else {
				$prepare[] = new InstallStep("Add the root partition on $disk", ['gpart', 'add', '-t', 'freebsd-ufs', '-a', '1m', '-l', 'rootfs', $disk]);
			}
			if (!$uefi) {
				// Boot code comes from the installed system, so it is written after the packages are in place.
				$program = $zfs ? 'gptzfsboot' : 'gptboot';
				$finalize[] = new InstallStep("Write BIOS boot code to $disk", ['gpart', 'bootcode', '-b', "$root/boot/pmbr", '-p', "$root/boot/$program", '-i', '1', $disk]);
			}
		}
		if ($uefi) {
			$finalize[] = new InstallStep('Create the EFI mount point', ['mkdir', '-p', "$root/boot/efi"]);
			foreach ($request->deviceNames() as $n => $disk) {
				$mount = "/tmp/fs-esp$n";
				$finalize[] = new InstallStep("Create a mount point for the EFI partition of $disk", ['mkdir', '-p', $mount]);
				$finalize[] = new InstallStep("Mount the EFI partition of $disk", ['mount', '-t', 'msdosfs', $esp[$n], $mount]);
				$finalize[] = new InstallStep("Create the EFI boot directory on $disk", ['mkdir', '-p', "$mount/EFI/BOOT"]);
				$finalize[] = new InstallStep("Copy the boot loader to $disk", ['cp', "$root/boot/loader.efi", "$mount/EFI/BOOT/BOOTX64.EFI"]);
				$finalize[] = new InstallStep("Unmount the EFI partition of $disk", ['umount', $mount]);
			}
		}
		$recovery = self::recoverySettings($zfs, $request->swapMebibytes > 0);
		$fstab = $request->swapMebibytes > 0 ? "/dev/gpt/swap0\tnone\tswap\tsw\t0\t0\n" : '';
		if ($uefi) {
			$fstab .= "/dev/gpt/efiboot0\t/boot/efi\tmsdosfs\trw\t2\t2\n";
		}
		if ($zfs) {
			[$more, $teardown, $loader] = self::zfs($request, $root, $rootPart);
			$prepare = [...$prepare, ...$more];
			return new self($root, $prepare, $finalize, $teardown, $fstab, $loader, ['zfs_enable' => 'YES'] + $recovery, 'zfs:' . $request->pool . '/ROOT/default');
		}
		$prepare[] = new InstallStep('Create the root file system', ['newfs', '-j', '-L', 'rootfs', $rootPart[0]]);
		$prepare[] = new InstallStep('Create the target directory', ['mkdir', '-p', $root]);
		$prepare[] = new InstallStep('Mount the root file system', ['mount', $rootPart[0], $root]);
		return new self($root, $prepare, $finalize, [new InstallStep('Unmount the root file system', ['umount', $root])],
			"/dev/gpt/rootfs\t/\tufs\trw\t1\t1\n" . $fstab, [], $recovery, 'ufs:/dev/gpt/rootfs');
	}

	/** Installed roots use the stock FreeBSD dumpon, savecore and fsck services. */
	public static function recoverySettings(bool $zfs, bool $hasSwap): array {
		return ['dumpdev' => $hasSwap ? 'AUTO' : 'NO', 'savecore_enable' => $hasSwap ? 'YES' : 'NO']
			+ ($zfs ? [] : ['fsck_y_enable' => 'YES', 'background_fsck' => 'NO']);
	}

	/**
	 * The pool and datasets every installation has, mounted under $root. The cloud images use them too (CloudImage).
	 * @param list<string> $topology empty for a stripe, else the vdev type
	 * @param list<string> $devices
	 * @return list<InstallStep>
	 */
	public static function zfsLayout(string $pool, array $topology, array $devices, string $root, array $poolOptions = []): array {
		$options = [];
		foreach ($poolOptions as $option) {
			array_push($options, '-o', $option);
		}
		$steps = [new InstallStep('Create the ZFS pool', ['zpool', 'create', '-f', '-o', "altroot=$root", '-o', 'autoexpand=on', ...$options,
			'-O', 'compression=lz4', '-O', 'atime=off', '-O', 'mountpoint=none', $pool, ...$topology, ...$devices])];
		// Same layout as the 1.2 installer: the configuration (cf) and the package state live inside the boot environment,
		// so switching or rolling back an environment brings its own configuration and package database with it.
		$datasets = [
			['ROOT', ['mountpoint=none']],
			['ROOT/default', ['mountpoint=/']],
			['ROOT/default/cf', ['mountpoint=/cf', 'setuid=off', 'exec=off']],
			['tmp', ['mountpoint=/tmp', 'exec=on', 'setuid=off']],
			['home', ['mountpoint=/home']],
			['var', ['mountpoint=/var']],
			['var/cache', ['mountpoint=/var/cache', 'setuid=off', 'exec=off', 'compression=off']],
			['var/db', ['mountpoint=/var/db', 'setuid=off', 'exec=off']],
			['var/empty', ['mountpoint=/var/empty']],
			['var/log', ['mountpoint=/var/log', 'setuid=off', 'exec=off']],
			['var/tmp', ['mountpoint=/var/tmp', 'setuid=off']],
			['ROOT/default/var_cache_pkg', ['mountpoint=/var/cache/pkg', 'setuid=off', 'exec=off']],
			['ROOT/default/var_db_pkg', ['mountpoint=/var/db/pkg', 'setuid=off', 'exec=off']],
		];
		foreach ($datasets as [$name, $properties]) {
			$options = [];
			foreach ($properties as $property) {
				array_push($options, '-o', $property);
			}
			$steps[] = new InstallStep("Create dataset $pool/$name", ['zfs', 'create', ...$options, "$pool/$name"]);
		}
		// Boot environment datasets mount only for the environment that boots (rc.d/zfsbe and freesense_zfs_be_mounts), never through
		// `zfs mount -a`: otherwise every other environment's root and cf mount over the running ones (bsdinstall sets noauto too).
		$steps[] = new InstallStep('Mount boot environment datasets only when booted', ['zfs', 'set', 'canmount=noauto', "$pool/ROOT/default", "$pool/ROOT/default/cf",
			"$pool/ROOT/default/var_cache_pkg", "$pool/ROOT/default/var_db_pkg"]);
		$steps[] = new InstallStep('Make the default boot environment bootable', ['zpool', 'set', "bootfs=$pool/ROOT/default", $pool]);
		return $steps;
	}

	/**
	 * @param array<int, string> $rootPart the ZFS partition device of each disk
	 * @return array{0: list<InstallStep>, 1: list<InstallStep>, 2: array<string, string>}
	 */
	private static function zfs(StorageRequest $request, string $root, array $rootPart): array {
		$pool = $request->pool;
		$devices = array_values($rootPart);
		$topology = $request->layout === 'stripe' ? [] : [$request->layout];
		$steps = self::zfsLayout($pool, $topology, $devices, $root);
		$teardown = [new InstallStep('Unmount the pool', ['zfs', 'umount', '-a'], true), new InstallStep('Export the pool', ['zpool', 'export', $pool])];
		// No vfs.root.mountfrom: the loader derives the root from the boot environment it boots (bootfs, or a one-time
		// `bectl activate -t`). A fixed root in loader.conf mounted ROOT/default whatever environment was chosen.
		return [$steps, $teardown, ['zfs_load' => 'YES']];
	}
}
