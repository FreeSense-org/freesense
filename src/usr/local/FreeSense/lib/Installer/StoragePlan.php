<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Installer;

/* The complete, ordered storage work for one request: partition, format, mount, make bootable, unmount. Pure data. */
final readonly class StoragePlan {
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
		$uefi = $request->efi();
		$bios = $request->bios();
		$ufsMirror = !$zfs && $request->layout === 'mirror';
		$prepare = [];
		$finalize = [];
		$esp = [];
		$rootPart = [];
		$swapPart = [];
		foreach ($request->deviceNames() as $n => $disk) {
			// Partition devices exist as soon as gpart adds them. Label nodes appear a moment later, so steps use these.
			$index = 1;
			$bootIndex = 1;
			$prepare[] = new InstallStep("Clear any old partition table on $disk", ['gpart', 'destroy', '-F', $disk], true);
			$prepare[] = new InstallStep("Create a GPT on $disk", ['gpart', 'create', '-s', 'gpt', $disk]);
			if ($uefi) {
				$esp[$n] = "/dev/{$disk}p$index";
				$index++;
				$prepare[] = new InstallStep("Add the EFI partition on $disk", ['gpart', 'add', '-t', 'efi', '-a', '1m', '-s', $request->espMebibytes . 'm', '-l', "efiboot$n", $disk]);
				$prepare[] = new InstallStep("Format the EFI partition on $disk", ['newfs_msdos', '-F', '32', '-c', '1', '-L', 'EFISYS' . $n, $esp[$n]]);
			}
			if ($bios) {
				$bootIndex = $index;
				$index++;
				$prepare[] = new InstallStep("Add the BIOS boot partition on $disk", ['gpart', 'add', '-t', 'freebsd-boot', '-a', '4k', '-s', self::BOOT_SIZE, '-l', "gptboot$n", $disk]);
			}
			if ($request->hasSwapOn($n)) {
				$swapPart[$n] = "/dev/{$disk}p$index";
				$index++;
				$prepare[] = new InstallStep("Add the swap partition on $disk", ['gpart', 'add', '-t', 'freebsd-swap', '-a', '1m', '-s', $request->swapMebibytes . 'm', '-l', "swap$n", $disk]);
			}
			$rootPart[$n] = "/dev/{$disk}p$index";
			if ($zfs) {
				$prepare[] = new InstallStep("Add the ZFS partition on $disk", ['gpart', 'add', '-t', 'freebsd-zfs', '-a', '1m', '-l', "zfs$n", $disk]);
				$prepare[] = new InstallStep("Clear old ZFS labels on $disk", ['zpool', 'labelclear', '-f', $rootPart[$n]], true);
			} else {
				// Mirrored roots need a label per disk: two partitions must not share one GPT label.
				$prepare[] = new InstallStep("Add the root partition on $disk", ['gpart', 'add', '-t', 'freebsd-ufs', '-a', '1m', '-l', $ufsMirror ? "rootfs$n" : 'rootfs', $disk]);
			}
			if ($bios) {
				// Boot code comes from the installed system, so it is written after the packages are in place.
				$program = $zfs ? 'gptzfsboot' : 'gptboot';
				$finalize[] = new InstallStep("Write BIOS boot code to $disk", ['gpart', 'bootcode', '-b', "$root/boot/pmbr", '-p', "$root/boot/$program", '-i', (string)$bootIndex, $disk]);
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
		$teardown = [];
		$loader = [];
		$fstab = '';
		if ($request->swapMebibytes > 0) {
			$suffix = $request->encryptSwap ? '.eli' : '';
			if ($request->mirrorSwap) {
				// As the 1.2 installer: every disk carries a swap partition and gmirror joins them under /dev/mirror/swap.
				$prepare[] = new InstallStep('Mirror the swap partitions', ['gmirror', 'label', '-F', '-h', '-b', 'round-robin', 'swap', ...array_values($swapPart)]);
				$teardown[] = new InstallStep('Stop the swap mirror', ['gmirror', 'stop', 'swap'], true);
				$loader['geom_mirror_load'] = 'YES';
				$fstab .= "/dev/mirror/swap$suffix\tnone\tswap\tsw\t0\t0\n";
			} else {
				$fstab .= "/dev/gpt/swap0$suffix\tnone\tswap\tsw\t0\t0\n";
			}
			if ($request->encryptSwap) {
				$loader['geom_eli_load'] = 'YES';
			}
		}
		if ($uefi) {
			$fstab .= "/dev/gpt/efiboot0\t/boot/efi\tmsdosfs\trw\t2\t2\n";
		}
		// A crash dump cannot be written to swap under a one-time key.
		$recovery = self::recoverySettings($zfs, $request->swapMebibytes > 0 && !$request->encryptSwap);
		if ($zfs) {
			[$more, $zfsTeardown, $zfsLoader] = self::zfs($request, $root, $rootPart);
			return new self($root, [...$prepare, ...$more], $finalize, [...$zfsTeardown, ...$teardown], $fstab, $zfsLoader + $loader,
				['zfs_enable' => 'YES'] + $recovery, 'zfs:' . $request->pool . '/ROOT/default');
		}
		if ($ufsMirror) {
			$prepare[] = new InstallStep('Mirror the root partitions', ['gmirror', 'label', '-v', '-h', '-b', 'round-robin', 'rootfs', ...array_values($rootPart)]);
			$device = '/dev/mirror/rootfs';
			$teardown = [new InstallStep('Unmount the root file system', ['umount', $root]), new InstallStep('Stop the root mirror', ['gmirror', 'stop', 'rootfs'], true), ...$teardown];
			$loader['geom_mirror_load'] = 'YES';
			$spec = "/dev/mirror/rootfs\t/\tufs\trw\t1\t1\n";
			$rootSpec = 'ufs:/dev/mirror/rootfs';
		} else {
			$device = $rootPart[0];
			$teardown = [new InstallStep('Unmount the root file system', ['umount', $root]), ...$teardown];
			$spec = "/dev/gpt/rootfs\t/\tufs\trw\t1\t1\n";
			$rootSpec = 'ufs:/dev/gpt/rootfs';
		}
		$prepare[] = new InstallStep('Create the root file system', ['newfs', '-j', '-L', 'rootfs', $device]);
		$prepare[] = new InstallStep('Create the target directory', ['mkdir', '-p', $root]);
		$prepare[] = new InstallStep('Mount the root file system', ['mount', $device, $root]);
		return new self($root, $prepare, $finalize, $teardown, $spec . $fstab, $loader, $recovery, $rootSpec);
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
		$steps = [];
		$teardown = [];
		$devices = array_values($rootPart);
		$loader = ['zfs_load' => 'YES'];
		if ($request->encrypt) {
			// GELI under every pool member, as the 1.2 installer did: the loader (-g) asks for the passphrase at each boot and
			// -b attaches the provider for the kernel. The passphrase reaches geli on its standard input, never on a command line.
			$passphrase = (string)$request->passphrase;
			$encrypted = [];
			foreach ($devices as $n => $device) {
				$steps[] = new InstallStep("Encrypt the ZFS partition $device", ['geli', 'init', '-b', '-g', '-B', 'none', '-e', 'AES-XTS', '-l', '256', '-s', '4096', '-J', '-', $device], false, $passphrase);
				$steps[] = new InstallStep("Unlock the ZFS partition $device", ['geli', 'attach', '-j', '-', $device], false, $passphrase);
				$encrypted[$n] = "$device.eli";
				$teardown[] = new InstallStep("Lock the ZFS partition $device", ['geli', 'detach', "$device.eli"], true);
			}
			$devices = $encrypted;
			$loader['geom_eli_load'] = 'YES';
		}
		$members = match ($request->layout) {
			'stripe' => $devices,
			'raid10' => array_merge(...array_map(static fn(array $pair): array => ['mirror', ...$pair], array_chunk($devices, 2))),
			default => [$request->layout, ...$devices],
		};
		$steps = [...$steps, ...self::zfsLayout($pool, [], $members, $root, $request->force4k ? ['ashift=12'] : [])];
		// The pool is exported before its providers are detached.
		array_unshift($teardown, new InstallStep('Unmount the pool', ['zfs', 'umount', '-a'], true), new InstallStep('Export the pool', ['zpool', 'export', $pool]));
		// No vfs.root.mountfrom: the loader derives the root from the boot environment it boots (bootfs, or a one-time
		// `bectl activate -t`). A fixed root in loader.conf mounted ROOT/default whatever environment was chosen.
		return [$steps, $teardown, $loader];
	}
}
