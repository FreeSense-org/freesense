<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Cloud images: the boot and service files of the image and the disk commands of both file systems.
use FreeSense\Installer\CloudImage;
use FreeSense\Installer\InstallStep;
use FreeSense\Installer\TargetConfiguration;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function check(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

/** @param list<InstallStep> $steps */
function lines(array $steps): array {
	return array_map(static fn(InstallStep $step): string => $step->line(), $steps);
}

$ttys = "console\tnone\tunknown\toff secure\nttyv0\t\"/usr/libexec/getty Pc\"\txterm\tonifexists secure\nttyv1\t\"/usr/libexec/getty Pc\"\txterm\ton secure\n"
	. "ttyu0\t\"/usr/libexec/getty 3wire\"\tvt100\tonifconsole secure\n";

foreach (['ufs', 'zfs'] as $filesystem) {
	$zfs = $filesystem === 'zfs';
	$files = CloudImage::files($filesystem, $ttys);
	$rc = $files['/etc/rc.conf'][1];
	foreach (['cloudinit_enable', 'freesense_cloud_enable', 'growfs_enable', 'freesense_config_enable', 'freesense_routing_enable'] as $name) {
		check(str_contains($rc, "$name=\"YES\"\n"), "$filesystem: $name is on.");
	}
	check(str_contains($rc, "growfs_swap_size=\"0\"\n") && str_contains($rc, "sshd_enable=\"NO\"\n"), 'No swap; SSH is off until keys arrive.');
	// Each agent decides for itself which host it runs on.
	check(preg_match('/qemu_guest_agent|vmware_guest/', $rc) !== 1, 'The image sets no guest agent.');
	check(str_contains($rc, 'zfs_enable="YES"') === $zfs, 'ZFS is enabled on ZFS only.');
	foreach (array_keys(TargetConfiguration::APPLIANCE_RC) as $name) {
		check(str_contains($rc, "$name="), "$filesystem: the appliance setting $name is kept.");
	}
	$loader = $files['/boot/loader.conf'][1];
	check(str_contains($loader, 'debug.debugger_on_panic="0"'), 'A panic can reboot without a console.');
	check(str_contains($rc, 'dumpdev="NO"') && str_contains($rc, 'savecore_enable="NO"'), 'The cloud disk has no dump device.');
	check(str_contains($rc, 'fsck_y_enable="YES"') === !$zfs && str_contains($rc, 'background_fsck="NO"') === !$zfs,
		'Only the UFS image enables foreground repair.');
	check(str_contains($loader, 'boot_serial="YES"') && str_contains($loader, 'boot_multicons="YES"') && str_contains($loader, 'comconsole_speed="115200"')
		&& !str_contains($loader, "\nconsole=") && !str_contains($loader, 'vfs.root.mountfrom'), 'Serial console for both firmware kinds.');
	check(str_contains($loader, 'boot_mute="NO"') && !str_contains($loader, 'boot_mute="YES"') && !str_contains($loader, 'init_rc=')
		&& str_contains($loader, 'kern.cam.boot_delay="10000"'), 'A cloud image does not hide its boot, as in 1.2.');
	check(str_contains($loader, 'zfs_load="YES"') === $zfs, 'The ZFS module loads on ZFS only.');
	check(str_contains($loader, 'kern.geom.label.gptid.enable="0"') === $zfs && ($zfs || str_contains($files['/etc/fstab'][1], 'rw,noatime')), 'The 1.2 disk settings.');
	check(str_contains($files['/etc/fstab'][1], "/dev/gpt/rootfs\t/\tufs") === !$zfs && str_contains($files['/etc/fstab'][1], '/dev/gpt/efiboot0')
		&& !str_contains($files['/etc/fstab'][1], 'swap'), 'The disks are named by label.');
	check(str_contains($files['/etc/ttys'][1], "ttyu0\t\"/usr/local/sbin/freesense-console\"") && str_contains($files['/etc/ttys'][1], "ttyv1\tnone"),
		'The console menu.');
	check($files['/firstboot'] === [0644, ''] && $files['/boot.config'][1] === "-S115200 -Dh\n", 'First boot and boot blocks.');
	check(!isset($files['/etc/hostid']) && preg_grep('/config\.xml|password|authorized_keys/', array_keys($files)) === [], 'No identity and no secret.');

	$plan = CloudImage::plan($filesystem, 'md0', '/work/mnt');
	$prepare = lines($plan->prepare);
	check($prepare[0] === 'gpart create -s gpt md0' && str_contains($prepare[1], 'freebsd-boot') && str_contains($prepare[2], '-t efi')
		&& str_contains($prepare[3], $zfs ? 'freebsd-zfs' : 'freebsd-ufs'), 'BIOS and UEFI partitions, the root last.');
	check(in_array('gpart bootcode -b /work/mnt/boot/pmbr -p /work/mnt/boot/' . ($zfs ? 'gptzfsboot' : 'gptboot') . ' -i 1 md0',
		lines($plan->finalize), true), 'BIOS boot code.');
	check(in_array('cp /work/mnt/boot/loader.efi /work/mnt-esp/EFI/BOOT/BOOTX64.EFI', lines($plan->finalize), true), 'The EFI loader.');
	if ($zfs) {
		check(preg_grep('/\Azpool create .*-o ashift=12 /', $prepare) !== [], 'A pool with 4 KiB sectors.');
		check(in_array('zpool set bootfs=zroot/ROOT/default zroot', $prepare, true)
			&& in_array('zfs create -o mountpoint=/cf -o setuid=off -o exec=off zroot/ROOT/default/cf', $prepare, true), 'The installer\'s datasets.');
		check(lines($plan->teardown) === ['zpool export zroot'], 'Only the image pool is released.');
	} else {
		check(in_array('newfs -U -L rootfs /dev/md0p3', $prepare, true) && lines($plan->teardown) === ['umount /work/mnt'], 'UFS.');
	}
}

$script = CloudImage::script([new InstallStep('a', ['echo', "a b'c"]), new InstallStep('b', ['false'], true)]);
check($script === "echo 'a b'\\''c'\nfalse || :\n", 'Shell lines are quoted and optional steps may fail.');

foreach ([['xfs', 'md0', '/work/mnt'], ['ufs', 'ada0', '/work/mnt'], ['ufs', 'md0', 'work/mnt'], ['ufs', 'md0', '/work/../mnt']] as $bad) {
	try {
		CloudImage::plan(...$bad);
	} catch (InvalidArgumentException) {
		continue;
	}
	throw new RuntimeException('Accepted ' . implode(' ', $bad));
}

$root = sys_get_temp_dir() . '/fs-cloud-image-' . bin2hex(random_bytes(6));
mkdir($root . '/etc', 0700, true);
mkdir($root . '/boot');
file_put_contents($root . '/etc/ttys', $ttys);
CloudImage::write($root, 'ufs');
CloudImage::write($root, 'zfs');
check(str_contains((string)file_get_contents($root . '/etc/rc.conf'), 'zfs_enable') && is_file($root . '/firstboot'), 'The second file system replaces the files.');
foreach (['/etc/fstab', '/etc/rc.conf', '/etc/ttys', '/boot/loader.conf', '/boot.config', '/firstboot'] as $path) {
	unlink($root . $path);
}
rmdir($root . '/etc');
rmdir($root . '/boot');
rmdir($root);

echo "CloudImageTest passed\n";
