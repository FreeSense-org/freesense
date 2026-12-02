<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

use InvalidArgumentException;
use RuntimeException;

/*
 * What turns an installed package root into a cloud image: a disk that boots with BIOS and UEFI, and the boot and service
 * settings of an appliance whose first boot is set up from a cloud datasource (Cloud\CloudProvisioning). There is no
 * installer handoff and no password. Content and commands only; the image build (freesense-os-base, stage cloud) runs them.
 */
final class CloudImage {
	public const string POOL = 'zroot';
	public const string HOSTNAME = 'FreeSense.home.arpa';
	/**
	 * Beside the appliance's own rc.conf. The guest agents are absent on purpose: each starts only on its own host, and a
	 * setting here would override the package that decides it.
	 */
	public const array RC = ['cloudinit_enable' => 'YES', 'freesense_cloud_enable' => 'YES',
		// The stock growfs service grows the root on the first boot; it adds no swap partition.
		'growfs_enable' => 'YES', 'growfs_swap_size' => '0'];

	/**
	 * Files of the image root. /firstboot makes rc run growfs and the other first-boot services once.
	 * @return array<string, array{0: int, 1: string}> path => [mode, content]
	 */
	public static function files(string $filesystem, string $ttys): array {
		self::filesystem($filesystem);
		$zfs = $filesystem === 'zfs';
		$rc = ['hostname' => self::HOSTNAME] + TargetConfiguration::APPLIANCE_RC + self::RC
			+ StoragePlan::recoverySettings($zfs, false) + ($zfs ? ['zfs_enable' => 'YES'] : []);
		// As on the installer medium, a disk that boots both ways names no console: the loader refuses the whole list when
		// one name does not exist under the firmware it runs on.
		// As in 1.2, a cloud image shows the kernel and rc on the serial line from the first boot: no muted console and no
		// boot screen, so a provider's console log tells what a machine is doing. The CAM delay waits for slow virtual disks.
		$loader = ['boot_mute' => 'NO', 'kern.cam.boot_delay' => '10000'] + TargetConfiguration::PANIC_LOADER + InstallerMedia::loader('hybrid')
			+ ['beastie_disable' => 'NO']
			// The pool names its disks by GPT label; as in 1.2 they appear under no second name.
			+ ($zfs ? ['zfs_load' => 'YES', 'kern.geom.label.disk_ident.enable' => '0', 'kern.geom.label.gptid.enable' => '0'] : []);
		$fstab = "# Device\tMountpoint\tFStype\tOptions\tDump\tPass#\n"
			. ($zfs ? '' : "/dev/gpt/rootfs\t/\tufs\trw,noatime\t1\t1\n") . "/dev/gpt/efiboot0\t/boot/efi\tmsdosfs\trw\t2\t2\n";
		return [
			'/etc/fstab' => [0644, $fstab],
			'/etc/rc.conf' => [0644, TargetConfiguration::assignments($rc)],
			'/etc/ttys' => [0644, TargetConfiguration::ttys($ttys)],
			'/boot/loader.conf' => [0644, TargetConfiguration::assignments($loader)],
			// The boot blocks print to the serial line too.
			'/boot.config' => [0644, "-S115200 -Dh\n"],
			'/firstboot' => [0644, ''],
		];
	}

	/** Write the files into an image root. It may be called again for the other file system. */
	public static function write(string $root, string $filesystem): void {
		$ttys = file_get_contents($root . '/etc/ttys');
		if ($ttys === false) {
			throw new RuntimeException('The image root has no terminal table.');
		}
		foreach (self::files($filesystem, $ttys) as $path => [$mode, $content]) {
			if (file_put_contents($root . $path, $content) !== strlen($content) || !chmod($root . $path, $mode)) {
				throw new RuntimeException("Cannot write $path.");
			}
		}
	}

	/**
	 * The disk of an image on a memory disk: GPT with the BIOS boot code, the EFI system partition and, last so that it can
	 * grow, the root. UFS has soft updates without a journal, the form growfs is proven with on a first boot.
	 */
	public static function plan(string $filesystem, string $disk, string $root): StoragePlan {
		self::filesystem($filesystem);
		if (preg_match('/\Amd[0-9]{1,3}\z/D', $disk) !== 1) {
			throw new InvalidArgumentException('An image is written to a memory disk.');
		}
		if (preg_match('#\A(?:/[A-Za-z0-9_.-]+)+\z#D', $root) !== 1 || str_contains($root, '..')) {
			throw new InvalidArgumentException('The image root must be an absolute path.');
		}
		$zfs = $filesystem === 'zfs';
		$esp = $root . '-esp';
		$partition = "/dev/{$disk}p3";
		$prepare = [
			new InstallStep('Create a GPT', ['gpart', 'create', '-s', 'gpt', $disk]),
			new InstallStep('Add the BIOS boot partition', ['gpart', 'add', '-t', 'freebsd-boot', '-a', '4k', '-s', '512k', '-l', 'gptboot0', $disk]),
			new InstallStep('Add the EFI partition', ['gpart', 'add', '-t', 'efi', '-a', '1m', '-s', '260m', '-l', 'efiboot0', $disk]),
			new InstallStep('Add the root partition', ['gpart', 'add', '-t', $zfs ? 'freebsd-zfs' : 'freebsd-ufs', '-a', '1m',
				'-l', $zfs ? 'zfs0' : 'rootfs', $disk]),
			new InstallStep('Format the EFI partition', ['newfs_msdos', '-F', '32', '-c', '1', '-L', 'EFISYS0', "/dev/{$disk}p2"]),
			new InstallStep('Create the mount points', ['mkdir', '-p', $root, $esp]),
		];
		if ($zfs) {
			$prepare = [...$prepare, ...StoragePlan::zfsLayout(self::POOL, [], [$partition], $root, ['ashift=12'])];
		} else {
			$prepare[] = new InstallStep('Create the root file system', ['newfs', '-U', '-L', 'rootfs', $partition]);
			$prepare[] = new InstallStep('Mount the root file system', ['mount', $partition, $root]);
		}
		$finalize = [
			new InstallStep('Write the BIOS boot code', ['gpart', 'bootcode', '-b', "$root/boot/pmbr",
				'-p', "$root/boot/" . ($zfs ? 'gptzfsboot' : 'gptboot'), '-i', '1', $disk]),
			new InstallStep('Create the EFI mount point', ['mkdir', '-p', "$root/boot/efi"]),
			new InstallStep('Mount the EFI partition', ['mount', '-t', 'msdosfs', "/dev/{$disk}p2", $esp]),
			new InstallStep('Create the EFI boot directory', ['mkdir', '-p', "$esp/EFI/BOOT"]),
			new InstallStep('Copy the boot loader', ['cp', "$root/boot/loader.efi", "$esp/EFI/BOOT/BOOTX64.EFI"]),
			new InstallStep('Unmount the EFI partition', ['umount', $esp]),
		];
		// Never `zfs umount -a`: the build host has file systems of its own. Exporting unmounts the image's.
		$teardown = [$zfs ? new InstallStep('Export the pool', ['zpool', 'export', self::POOL])
			: new InstallStep('Unmount the root file system', ['umount', $root])];
		return new StoragePlan($root, $prepare, $finalize, $teardown, self::files($filesystem, '')['/etc/fstab'][1], [], [],
			$zfs ? 'zfs:' . self::POOL . '/ROOT/default' : 'ufs:/dev/gpt/rootfs');
	}

	/** @param list<InstallStep> $steps as a script for `sh -eu` */
	public static function script(array $steps): string {
		return implode('', array_map(static fn(InstallStep $step): string => $step->line() . ($step->optional ? ' || :' : '') . "\n", $steps));
	}

	private static function filesystem(string $filesystem): void {
		if (!in_array($filesystem, StorageRequest::FILESYSTEMS, true)) {
			throw new InvalidArgumentException('File system must be ufs or zfs.');
		}
	}
}
