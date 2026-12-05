<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Installer\InstallStep;
use FreeSense\Installer\StoragePlan;
use FreeSense\Installer\StorageRequest;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkPlan(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

/** @param list<InstallStep> $steps */
function lines(array $steps): array {
	return array_map(static fn(InstallStep $step): string => $step->line(), $steps);
}

function has(array $lines, string $needle): bool {
	return in_array($needle, $lines, true);
}

function refusesRequest(callable $make, string $message): void {
	try {
		$make();
	} catch (InvalidArgumentException) {
		return;
	}
	throw new RuntimeException($message);
}

$gib = 1024 ** 3;
$disk = static fn(string ...$names): array => array_fill_keys($names, 16 * $gib);

// UFS on UEFI with swap.
$ufs = StoragePlan::for(new StorageRequest($disk('da0'), 'uefi', 'ufs', 'stripe', 2048));
$prepare = lines($ufs->prepare);
checkPlan(has($prepare, 'gpart create -s gpt da0'), 'UFS creates a GPT.');
checkPlan(has($prepare, 'gpart add -t efi -a 1m -s 260m -l efiboot0 da0'), 'UEFI adds the EFI partition.');
checkPlan(has($prepare, 'gpart add -t freebsd-swap -a 1m -s 2048m -l swap0 da0'), 'Swap is its own labelled partition.');
checkPlan(has($prepare, 'gpart add -t freebsd-ufs -a 1m -l rootfs da0'), 'The root partition takes the rest of the disk.');
checkPlan(has($prepare, 'newfs -j -L rootfs /dev/da0p3'), 'UFS uses journaled soft updates.');
checkPlan(has($prepare, 'mount /dev/da0p3 /mnt'), 'The root is mounted at the target.');
checkPlan(!has($prepare, 'zpool'), 'UFS never runs ZFS.');
checkPlan(str_contains($ufs->fstab, "/dev/gpt/rootfs\t/\tufs\trw\t1\t1") && str_contains($ufs->fstab, 'swap0') && str_contains($ufs->fstab, 'efiboot0'), 'fstab names the labels.');
$finish = lines($ufs->finalize);
checkPlan(has($finish, 'cp /mnt/boot/loader.efi /tmp/fs-esp0/EFI/BOOT/BOOTX64.EFI'), 'The EFI loader is copied to the fallback path.');
checkPlan($ufs->rootSpec === 'ufs:/dev/gpt/rootfs' && $ufs->loader === [], 'UFS root specification.');
checkPlan(lines($ufs->teardown) === ['umount /mnt'], 'UFS is unmounted at the end.');

// UFS on BIOS boots from freebsd-boot with gptboot.
$bios = StoragePlan::for(new StorageRequest($disk('ada0'), 'bios', 'ufs'));
checkPlan(has(lines($bios->prepare), 'gpart add -t freebsd-boot -a 4k -s 512k -l gptboot0 ada0'), 'BIOS adds the boot partition.');
checkPlan(has(lines($bios->finalize), 'gpart bootcode -b /mnt/boot/pmbr -p /mnt/boot/gptboot -i 1 ada0'), 'BIOS UFS writes gptboot.');
checkPlan(!str_contains($bios->fstab, 'swap') && !str_contains($bios->fstab, 'efi'), 'No swap and no EFI mount without them.');

// ZFS layouts.
$cases = ['stripe' => [['da0'], ''], 'mirror' => [['da0', 'da1'], 'mirror '], 'raidz1' => [['da0', 'da1', 'da2'], 'raidz1 '],
	'raidz2' => [['da0', 'da1', 'da2', 'da3'], 'raidz2 '], 'raidz3' => [['da0', 'da1', 'da2', 'da3', 'da4'], 'raidz3 ']];
foreach ($cases as $layout => [$names, $word]) {
	$zfs = StoragePlan::for(new StorageRequest($disk(...$names), 'uefi', 'zfs', $layout, 0, 'tank'));
	$prepare = lines($zfs->prepare);
	$devices = implode(' ', array_map(static fn(string $name): string => "/dev/{$name}p2", $names));
	checkPlan(has($prepare, "zpool create -f -o altroot=/mnt -o autoexpand=on -o ashift=12 -O compression=lz4 -O atime=off -O mountpoint=none tank $word$devices"), "ZFS $layout pool command.");
	checkPlan(has($prepare, 'zfs create -o mountpoint=/ tank/ROOT/default'), "ZFS $layout boot environment dataset.");
	checkPlan(has($prepare, 'zpool set bootfs=tank/ROOT/default tank'), "ZFS $layout sets bootfs.");
	checkPlan(
		has($prepare,
		'zfs set canmount=noauto tank/ROOT/default tank/ROOT/default/cf tank/ROOT/default/var_cache_pkg tank/ROOT/default/var_db_pkg'), "ZFS $layout keeps boot environment datasets out of zfs mount -a.");
	checkPlan(has($prepare, 'zfs create -o mountpoint=/cf -o setuid=off -o exec=off tank/ROOT/default/cf'), "ZFS $layout keeps the configuration inside the boot environment.");
	checkPlan(
		has($prepare,
		'zfs create -o mountpoint=/var/db/pkg -o setuid=off -o exec=off tank/ROOT/default/var_db_pkg'), "ZFS $layout keeps the package database with its boot environment.");
	checkPlan(has($prepare, 'zfs create -o mountpoint=/var/log -o setuid=off -o exec=off tank/var/log')
		&& has($prepare, 'zfs create -o mountpoint=/home tank/home'), "ZFS $layout shared datasets.");
	$order = array_map(static fn(string $l): bool => str_contains($l, 'tank/var/db') && !str_contains($l, 'pkg'), $prepare);
	checkPlan(
		array_search(true, $order, true) < array_search('zfs create -o mountpoint=/var/db/pkg -o setuid=off -o exec=off tank/ROOT/default/var_db_pkg',
		$prepare, true), "var/db is created before var/db/pkg so the mounts nest.");
	foreach ($names as $n => $name) {
		checkPlan(has($prepare, "gpart add -t efi -a 1m -s 260m -l efiboot$n $name")
			&& has($prepare, "gpart add -t freebsd-zfs -a 1m -l zfs$n $name"), "Every ZFS $layout disk gets an EFI and a ZFS partition.");
		checkPlan(has(lines($zfs->finalize), "cp /mnt/boot/loader.efi /tmp/fs-esp$n/EFI/BOOT/BOOTX64.EFI"), "Every ZFS $layout disk can boot alone.");
	}
	checkPlan($zfs->loader === ['zfs_load' => 'YES'] && $zfs->rc === ['zfs_enable' => 'YES', 'dumpdev' => 'NO', 'savecore_enable' => 'NO'], "ZFS $layout loader and rc entries.");
	checkPlan(!str_contains($zfs->fstab, "\t/\t"), 'ZFS has no root fstab line.');
	checkPlan(lines($zfs->teardown) === ['zfs umount -a', 'zpool export tank'], 'ZFS exports at the end.');
	checkPlan($zfs->rootSpec === 'zfs:tank/ROOT/default', 'ZFS root specification.');
}

checkPlan($ufs->rc === ['dumpdev' => 'AUTO', 'savecore_enable' => 'YES', 'fsck_y_enable' => 'YES', 'background_fsck' => 'NO'],
	'UFS with swap enables dumps and foreground repair.');
checkPlan($bios->rc['dumpdev'] === 'NO' && $bios->rc['fsck_y_enable'] === 'YES', 'Swapless UFS still repairs its root.');

// ZFS on BIOS writes gptzfsboot to every disk.
$mirror = StoragePlan::for(new StorageRequest($disk('da0', 'da1'), 'bios', 'zfs', 'mirror', 1024));
checkPlan(has(lines($mirror->finalize), 'gpart bootcode -b /mnt/boot/pmbr -p /mnt/boot/gptzfsboot -i 1 da0')
	&& has(lines($mirror->finalize), 'gpart bootcode -b /mnt/boot/pmbr -p /mnt/boot/gptzfsboot -i 1 da1'), 'Both mirror disks get gptzfsboot.');
checkPlan(has(lines($mirror->prepare), 'gpart add -t freebsd-swap -a 1m -s 1024m -l swap0 da0')
	&& !has(lines($mirror->prepare), 'gpart add -t freebsd-swap -a 1m -s 1024m -l swap0 da1'), 'Swap only on the first disk.');

checkPlan($mirror->rc['dumpdev'] === 'AUTO' && $mirror->rc['savecore_enable'] === 'YES', 'ZFS uses the installed swap for dumps.');

// The installer addresses partitions, not labels, because label nodes appear a moment after gpart add.
checkPlan(
	has(lines($mirror->prepare),
	'zpool create -f -o altroot=/mnt -o autoexpand=on -o ashift=12 -O compression=lz4 -O atime=off -O mountpoint=none zroot mirror /dev/da0p3 /dev/da1p2'),
	'Swap shifts the first disk ZFS partition number only.');
checkPlan(has(lines($ufs->prepare), 'mount /dev/da0p3 /mnt') && has(lines($ufs->finalize), 'mount -t msdosfs /dev/da0p1 /tmp/fs-esp0'),
	'EFI is partition 1 and the UEFI swap partition comes before the root.');

// A custom root path is honoured and checked.
$other = StoragePlan::for(new StorageRequest($disk('da0'), 'bios', 'ufs'), '/target');
checkPlan(has(lines($other->prepare), 'mount /dev/da0p2 /target'), 'The root path is configurable.');
refusesRequest(fn() => StoragePlan::for(new StorageRequest($disk('da0')), '/mnt/../etc'), 'A root path with .. is refused.');
refusesRequest(fn() => StoragePlan::for(new StorageRequest($disk('da0')), 'mnt'), 'A relative root path is refused.');

// Request validation.
refusesRequest(fn() => new StorageRequest([], 'uefi', 'ufs'), 'No disks.');
refusesRequest(fn() => new StorageRequest($disk('da0', 'da1'), 'uefi', 'ufs'), 'UFS on two disks.');
refusesRequest(fn() => new StorageRequest($disk('da0'), 'uefi', 'ufs', 'mirror'), 'UFS with a ZFS layout.');
refusesRequest(fn() => new StorageRequest($disk('da0'), 'uefi', 'zfs', 'mirror'), 'A mirror of one disk.');
refusesRequest(fn() => new StorageRequest($disk('da0', 'da1'), 'uefi', 'zfs', 'raidz1'), 'raidz1 of two disks.');
refusesRequest(fn() => new StorageRequest($disk('da0'), 'uefi', 'zfs', 'raidz9'), 'Unknown layout.');
refusesRequest(fn() => new StorageRequest($disk('da0'), 'uefi', 'btrfs'), 'Unknown file system.');
refusesRequest(fn() => new StorageRequest($disk('da0'), 'efi', 'ufs'), 'Unknown firmware.');
refusesRequest(fn() => new StorageRequest($disk('sda'), 'uefi', 'ufs'), 'Unsupported disk name.');
refusesRequest(fn() => new StorageRequest(['da0; rm -rf /' => 16 * $gib], 'uefi', 'ufs'), 'A disk name with shell text.');
refusesRequest(fn() => new StorageRequest(['da0' => 4 * $gib], 'uefi', 'ufs'), 'A disk below 8 GiB.');
refusesRequest(fn() => new StorageRequest($disk('da0'), 'uefi', 'ufs', 'stripe', -1), 'Negative swap.');
refusesRequest(fn() => new StorageRequest($disk('da0'), 'uefi', 'zfs', 'stripe', 0, 'mirror'), 'A reserved pool name.');
refusesRequest(fn() => new StorageRequest($disk('da0'), 'uefi', 'zfs', 'stripe', 0, '1pool'), 'A pool name starting with a digit.');
refusesRequest(fn() => new StorageRequest($disk('da0'), 'uefi', 'zfs', 'stripe', 0, 'c0'), 'A pool name that looks like a device.');
refusesRequest(fn() => new InstallStep('x', []), 'An empty step.');
checkPlan((new InstallStep('x', ['echo', 'a b']))->line() === "echo 'a b'", 'Step lines quote words with spaces.');
echo "Installer storage plans passed UFS and ZFS stripe, mirror and raidz1 to raidz3 for UEFI and BIOS, boot code, swap, labels and refusals.\n";
