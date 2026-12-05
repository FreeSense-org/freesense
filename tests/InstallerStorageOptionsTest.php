<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Installer\InstallConfiguration;
use FreeSense\Installer\InstallStep;
use FreeSense\Installer\PlanRunner;
use FreeSense\Installer\StoragePlan;
use FreeSense\Installer\StorageRequest;
use FreeSense\Installer\TargetConfiguration;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkOptions(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

/** @param list<InstallStep> $steps @return list<string> */
function optionLines(array $steps): array {
	return array_map(static fn(InstallStep $step): string => $step->line(), $steps);
}

function optionRefused(callable $make, string $message): void {
	try {
		$make();
	} catch (InvalidArgumentException) {
		return;
	}
	throw new RuntimeException($message);
}

$gib = 1024 ** 3;
$disk = static fn(string ...$names): array => array_fill_keys($names, 16 * $gib);
$secret = 'correct horse battery staple';

// GELI under a ZFS mirror: every member is initialised and unlocked, the pool uses the .eli providers, teardown exports then detaches.
$eli = StoragePlan::for(new StorageRequest($disk('da0', 'da1'), 'uefi', 'zfs', 'mirror', 1024, 'tank', true, $secret, true));
$prepare = optionLines($eli->prepare);
foreach (['da0', 'da1'] as $name) {
	$device = "/dev/{$name}p" . ($name === 'da0' ? '3' : '2');
	checkOptions(in_array("geli init -b -g -B none -e AES-XTS -l 256 -s 4096 -J - $device", $prepare, true), "GELI initialises $name.");
	checkOptions(in_array("geli attach -j - $device", $prepare, true), "GELI unlocks $name.");
	checkOptions(in_array("geli detach $device.eli", optionLines($eli->teardown), true), "GELI detaches $name at the end.");
}
checkOptions(in_array('zpool create -f -o altroot=/mnt -o autoexpand=on -o ashift=12 -O compression=lz4 -O atime=off -O mountpoint=none tank mirror /dev/da0p3.eli /dev/da1p2.eli', $prepare, true),
	'The pool is built on the unlocked providers.');
$init = array_values(array_filter($eli->prepare, static fn(InstallStep $s): bool => $s->argv[0] === 'geli'));
checkOptions(count($init) === 4 && $init[0]->input === $secret && $init[1]->input === $secret, 'The passphrase travels on standard input.');
checkOptions(!str_contains(implode("\n", $prepare), $secret) && !str_contains(implode("\n", optionLines($eli->teardown)), $secret), 'The passphrase is never in a command line.');
checkOptions(array_search('zpool export tank', optionLines($eli->teardown), true) < array_search('geli detach /dev/da0p3.eli', optionLines($eli->teardown), true),
	'The pool is exported before the providers are detached.');
checkOptions($eli->loader === ['zfs_load' => 'YES', 'geom_eli_load' => 'YES'], 'The loader loads geom_eli for the encrypted pool.');
checkOptions(str_contains($eli->fstab, "/dev/gpt/swap0.eli\tnone\tswap"), 'Encrypted swap uses the .eli suffix.');
checkOptions($eli->rc['dumpdev'] === 'NO' && $eli->rc['savecore_enable'] === 'NO', 'No crash dump to swap under a one-time key.');

// Encrypted swap alone, no pool encryption.
$swapOnly = StoragePlan::for(new StorageRequest($disk('da0'), 'uefi', 'ufs', 'stripe', 512, encryptSwap: true));
checkOptions(str_contains($swapOnly->fstab, 'swap0.eli') && $swapOnly->loader === ['geom_eli_load' => 'YES'] && !in_array('geli', array_map(static fn($s) => $s->argv[0], $swapOnly->prepare), true),
	'Encrypted swap needs no pool encryption.');

// Mirrored swap: a swap partition on every disk joined by gmirror.
$mswap = StoragePlan::for(new StorageRequest($disk('da0', 'da1', 'da2'), 'bios', 'zfs', 'raidz1', 1024, 'tank', mirrorSwap: true));
$p = optionLines($mswap->prepare);
checkOptions(in_array('gpart add -t freebsd-swap -a 1m -s 1024m -l swap1 da1', $p, true) && in_array('gpart add -t freebsd-swap -a 1m -s 1024m -l swap2 da2', $p, true),
	'Mirrored swap puts a partition on every disk.');
checkOptions(in_array('gmirror label -F -h -b round-robin swap /dev/da0p2 /dev/da1p2 /dev/da2p2', $p, true), 'The swap partitions are joined.');
checkOptions(str_contains($mswap->fstab, "/dev/mirror/swap\tnone\tswap") && $mswap->loader['geom_mirror_load'] === 'YES', 'fstab and loader use the mirror.');
checkOptions(in_array('zpool create -f -o altroot=/mnt -o autoexpand=on -o ashift=12 -O compression=lz4 -O atime=off -O mountpoint=none tank raidz1 /dev/da0p3 /dev/da1p3 /dev/da2p3', $p, true),
	'The pool partitions follow the swap on every disk.');
checkOptions(in_array('gmirror stop swap', optionLines($mswap->teardown), true), 'The swap mirror is released at the end.');

// ZFS striped mirrors.
$raid10 = StoragePlan::for(new StorageRequest($disk('da0', 'da1', 'da2', 'da3'), 'uefi', 'zfs', 'raid10', 0, 'tank'));
checkOptions(in_array('zpool create -f -o altroot=/mnt -o autoexpand=on -o ashift=12 -O compression=lz4 -O atime=off -O mountpoint=none tank mirror /dev/da0p2 /dev/da1p2 mirror /dev/da2p2 /dev/da3p2',
	optionLines($raid10->prepare), true), 'raid10 is two mirror vdevs.');
optionRefused(fn() => new StorageRequest($disk('da0', 'da1', 'da2', 'da3', 'da4', 'da5', 'da6'), 'uefi', 'zfs', 'raid10'), 'raid10 needs an even number of disks.');
optionRefused(fn() => new StorageRequest($disk('da0', 'da1'), 'uefi', 'zfs', 'raid10'), 'raid10 of two disks.');

// 4 KiB sectors can be turned off; the ESP size is a setting.
$plain = StoragePlan::for(new StorageRequest($disk('da0'), 'uefi', 'zfs', 'stripe', 0, 'tank', force4k: false, espMebibytes: 512));
checkOptions(!str_contains(implode("\n", optionLines($plain->prepare)), 'ashift') && in_array('gpart add -t efi -a 1m -s 512m -l efiboot0 da0', optionLines($plain->prepare), true),
	'No ashift option when 4 KiB sectors are off, and the ESP size is applied.');
optionRefused(fn() => new StorageRequest($disk('da0'), 'uefi', 'ufs', espMebibytes: 8), 'A tiny ESP.');
optionRefused(fn() => new StorageRequest($disk('da0'), 'uefi', 'ufs', espMebibytes: 4096), 'A huge ESP.');

// Boot scheme "both": EFI and BIOS partitions, boot code at the BIOS partition, loader copy on the ESP.
$both = StoragePlan::for(new StorageRequest($disk('da0'), 'both', 'zfs', 'stripe', 1024, 'tank'));
$bp = optionLines($both->prepare);
checkOptions(in_array('gpart add -t efi -a 1m -s 260m -l efiboot0 da0', $bp, true) && in_array('gpart add -t freebsd-boot -a 4k -s 512k -l gptboot0 da0', $bp, true),
	'The hybrid scheme has both boot partitions.');
checkOptions(in_array('gpart bootcode -b /mnt/boot/pmbr -p /mnt/boot/gptzfsboot -i 2 da0', optionLines($both->finalize), true)
	&& in_array('cp /mnt/boot/loader.efi /tmp/fs-esp0/EFI/BOOT/BOOTX64.EFI', optionLines($both->finalize), true), 'Boot code goes to partition 2 and the loader to the ESP.');
checkOptions(in_array('zpool create -f -o altroot=/mnt -o autoexpand=on -o ashift=12 -O compression=lz4 -O atime=off -O mountpoint=none tank /dev/da0p4', $bp, true),
	'The ZFS partition follows ESP, boot and swap.');

// UFS mirror with gmirror.
$ufs = StoragePlan::for(new StorageRequest($disk('da0', 'da1'), 'uefi', 'ufs', 'mirror', 1024));
$up = optionLines($ufs->prepare);
checkOptions(in_array('gpart add -t freebsd-ufs -a 1m -l rootfs0 da0', $up, true) && in_array('gpart add -t freebsd-ufs -a 1m -l rootfs1 da1', $up, true),
	'Each mirror member has its own label.');
checkOptions(in_array('gmirror label -v -h -b round-robin rootfs /dev/da0p3 /dev/da1p2', $up, true), 'The root partitions are joined.');
checkOptions(in_array('newfs -j -L rootfs /dev/mirror/rootfs', $up, true) && in_array('mount /dev/mirror/rootfs /mnt', $up, true), 'UFS lives on the mirror.');
checkOptions(str_starts_with($ufs->fstab, "/dev/mirror/rootfs\t/\tufs\trw\t1\t1\n") && $ufs->rootSpec === 'ufs:/dev/mirror/rootfs'
	&& $ufs->loader === ['geom_mirror_load' => 'YES'], 'fstab, root specification and loader name the mirror.');
checkOptions(optionLines($ufs->teardown) === ['umount /mnt', 'gmirror stop rootfs'], 'The mirror is unmounted then stopped.');
checkOptions(!in_array('gmirror label -F -h -b round-robin swap /dev/da0p2', $up, true), 'Swap stays on the first disk without mirrored swap.');
foreach (['da0', 'da1'] as $name) {
	checkOptions(in_array("gpart bootcode -b /mnt/boot/pmbr -p /mnt/boot/gptboot -i 1 $name", optionLines(StoragePlan::for(
		new StorageRequest($disk('da0', 'da1'), 'bios', 'ufs', 'mirror'))->finalize), true), "Both UFS mirror disks get boot code ($name).");
}
optionRefused(fn() => new StorageRequest($disk('da0'), 'uefi', 'ufs', 'mirror'), 'A mirror of one disk.');
optionRefused(fn() => new StorageRequest($disk('da0', 'da1'), 'uefi', 'ufs', 'stripe'), 'A UFS stripe of two disks.');

// Refusals for the new options.
optionRefused(fn() => new StorageRequest($disk('da0'), 'uefi', 'ufs', 'stripe', 0, 'x', true, $secret), 'Encryption with UFS.');
optionRefused(fn() => new StorageRequest($disk('da0'), 'uefi', 'zfs', 'stripe', 0, 'tank', true), 'Encryption without a passphrase.');
optionRefused(fn() => new StorageRequest($disk('da0'), 'uefi', 'zfs', 'stripe', 0, 'tank', true, 'short'), 'A short passphrase.');
optionRefused(fn() => new StorageRequest($disk('da0'), 'uefi', 'zfs', 'stripe', 0, 'tank', true, "passphrase with \u{e5}"), 'A non-ASCII passphrase.');
optionRefused(fn() => new StorageRequest($disk('da0'), 'uefi', 'zfs', 'stripe', 0, 'tank', false, $secret), 'A passphrase without encryption.');
optionRefused(fn() => new StorageRequest($disk('da0'), 'uefi', 'zfs', 'stripe', 0, 'tank', encryptSwap: true), 'Encrypted swap without swap.');
optionRefused(fn() => new StorageRequest($disk('da0'), 'uefi', 'zfs', 'stripe', 1024, 'tank', mirrorSwap: true), 'Mirrored swap on one disk.');

// The unattended file carries the same options and checks them before any disk is touched.
$base = ['repository' => 'file:///media/repo', 'admin_password' => 'a long enough password', 'settings' => ['version' => 1, 'wan' => ['device' => 'em0'], 'lan' => ['device' => 'em1', 'address' => '192.168.10.1', 'prefix' => 24]]];
$config = InstallConfiguration::fromArray(['storage' => ['disks' => ['da0', 'da1'], 'filesystem' => 'zfs', 'layout' => 'mirror', 'swap' => 1024, 'firmware' => 'both',
	'encrypt' => true, 'passphrase' => $secret, 'encrypt_swap' => true, 'mirror_swap' => true, 'force_4k' => false, 'esp' => 128, 'pool' => 'tank']] + $base);
$request = $config->storageRequest(['da0' => 16 * $gib, 'da1' => 16 * $gib], 'uefi');
checkOptions($request->encrypt && $request->passphrase === $secret && $request->encryptSwap && $request->mirrorSwap && !$request->force4k
	&& $request->espMebibytes === 128 && $request->firmware === 'both' && $request->pool === 'tank', 'Every storage option reaches the request.');
$defaults = InstallConfiguration::fromArray(['storage' => ['disks' => ['da0']]] + $base)->storageRequest(['da0' => 16 * $gib], 'uefi');
checkOptions(!$defaults->encrypt && $defaults->force4k && $defaults->espMebibytes === 260 && !$defaults->mirrorSwap, 'Defaults are unchanged for a file without the new keys.');
$cases = [
	[['disks' => []], 'empty selection'],
	[['disks' => ['da0', 'da0']], 'duplicate disks'],
	[['disks' => ['da0'], 'encrypt' => true, 'passphrase' => $secret], 'UFS with encryption'],
	[['disks' => ['da0'], 'filesystem' => 'zfs', 'encrypt' => true], 'encryption without passphrase'],
	[['disks' => ['da0'], 'filesystem' => 'zfs', 'encrypt' => 'yes'], 'a text flag'],
	[['disks' => ['da0'], 'esp' => '260'], 'a text ESP size'],
	[['disks' => ['da0', 'da1'], 'filesystem' => 'ufs', 'layout' => 'stripe'], 'a UFS stripe of two disks'],
	[['disks' => ['da0'], 'mirror_swap' => true, 'swap' => 512], 'mirrored swap on one disk'],
	[['disks' => ['da0'], 'passphrase' => 7], 'a numeric passphrase'],
];
foreach ($cases as [$storage, $why]) {
	optionRefused(fn() => InstallConfiguration::fromArray(['storage' => $storage] + $base), "The file is refused for $why.");
}

// The runner hands the step input to the command and keeps it out of the log.
$seen = [];
$runner = new PlanRunner(static function (array $argv, ?string $input = null) use (&$seen): array {
	$seen[] = [$argv[0], $input];
	return [0, $input ?? 'ok'];
});
$runner->run([new InstallStep('with input', ['geli', 'init', '-J', '-', '/dev/x'], false, $secret), new InstallStep('without', ['true'])]);
checkOptions($seen === [['geli', $secret], ['true', null]], 'The runner passes the input to the command.');
checkOptions(!str_contains($runner->log(), $secret), 'The log never holds the passphrase.');

// The loader of a hybrid disk names no console, so the firmware picks its own.
$target = new TargetConfiguration($both, FreeSense\Installer\FirstBootSettings::fromArray($base['settings']),
	password_hash('x', PASSWORD_BCRYPT, ['cost' => 4]), 'both');
checkOptions(!array_key_exists('console', $target->loader()) && $target->loader()['boot_serial'] === 'YES' && $target->loader()['comconsole_speed'] === '115200',
	'A hybrid disk leaves the console to the firmware and keeps the serial settings.');

echo "Installer storage options passed GELI, encrypted and mirrored swap, raid10, UFS mirror, hybrid boot, ESP size, 4K, the unattended file and the step input.\n";
