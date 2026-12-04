<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Installer\FirstBootSettings;
use FreeSense\Installer\InstallConfiguration;
use FreeSense\Installer\Installation;
use FreeSense\Installer\PackageInstaller;
use FreeSense\Installer\PlanRunner;
use FreeSense\Installer\StoragePlan;
use FreeSense\Installer\TargetConfiguration;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkPipe(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function refusesConfig(array $input, string $message): void {
	try {
		InstallConfiguration::fromArray($input);
	} catch (InvalidArgumentException) {
		return;
	}
	throw new RuntimeException($message);
}

$gib = 1024 ** 3;
$settings = ['version' => 1, 'hostname' => 'edge', 'wan' => ['device' => 'em0'], 'lan' => ['device' => 'em1', 'address' => '192.168.10.1', 'prefix' => 24]];
$input = ['storage' => ['disks' => ['da0'], 'filesystem' => 'ufs', 'swap' => 1024], 'settings' => $settings, 'repository' => 'file:///media/repo',
	'admin_password' => 'correct horse battery'];
$config = InstallConfiguration::fromArray($input);
checkPipe(str_starts_with($config->adminHash, '$2y$12$') && password_verify('correct horse battery', $config->adminHash), 'The password is stored as a bcrypt hash.');
checkPipe($config->packages === PackageInstaller::DEFAULT_PACKAGES && $config->console === 'both' && $config->firmware === 'auto', 'Defaults.');
checkPipe(InstallConfiguration::fromJson(json_encode($input))->repository === 'file:///media/repo', 'JSON input.');
// The default selection is the minimal set plus an explicit list: never set-base or set-devel (the compiler toolchain).
$defaults = PackageInstaller::DEFAULT_PACKAGES;
checkPipe(array_intersect(['FreeBSD-set-base', 'FreeBSD-set-devel', 'FreeBSD-clang', 'FreeBSD-lld', 'FreeBSD-toolchain'], $defaults) === [],
	'The default packages leave out the compiler toolchain.');
checkPipe(array_diff(['FreeBSD-set-minimal', 'FreeBSD-kernel-freesense', 'FreeBSD-pf', 'FreeBSD-ssh', 'FreeBSD-openssl', 'FreeBSD-ipfw',
	'FreeBSD-hostapd', 'FreeBSD-bsnmp', 'FreeBSD-local-unbound', 'FreeBSD-ntp', 'FreeBSD-csh', 'pkg', 'nginx-lite', 'fcgiwrap',
	'FreeSense-system'], $defaults) === [] && count(array_unique($defaults)) === count($defaults), 'The default packages name every base program the System calls.');
checkPipe($defaults[0] === 'FreeBSD-set-minimal' && end($defaults) === 'FreeSense-system', 'The minimal set comes first, the System last.');

// Refusals before anything touches a disk.
refusesConfig([], 'Empty configuration.');
refusesConfig($input + ['surprise' => 1], 'Unknown key.');
refusesConfig(['admin_password' => 'short'] + $input, 'Short password.');
refusesConfig(['admin_password' => str_repeat('x', 73)] + $input, 'Password over bcrypt limit.');
refusesConfig($input + ['admin_password_hash' => 'x'], 'Password and hash together.');
refusesConfig(array_diff_key($input, ['admin_password' => 1]), 'No password at all.');
refusesConfig(['repository' => 'http://insecure.example/repo'] + $input, 'Plain http repository.');
refusesConfig(['repository' => 'file:///a/../../etc'] + $input, 'Repository path escape.');
refusesConfig(['packages' => ['ok', 'bad name; rm -rf /']] + $input, 'Package name with shell text.');
refusesConfig(['packages' => []] + $input, 'No packages.');
refusesConfig(['console' => 'teletype'] + $input, 'Unknown console.');
refusesConfig(['storage' => ['disks' => 'da0']] + $input, 'Disks as text.');
refusesConfig(['storage' => ['disks' => ['da0'], 'firmware' => 'coreboot']] + $input, 'Unknown firmware.');
refusesConfig(['settings' => ['version' => 1]] + $input, 'Settings without interfaces.');

// Package steps run pkg against the target root with our repository.
$fingerprint = str_repeat('ab', 32);
$pkg = new PackageInstaller('/mnt', 'https://pkg.freesense.example/2.0', ['FreeBSD-set-minimal', 'FreeBSD-kernel-freesense'], fingerprint: $fingerprint);
checkPipe(str_contains($pkg->repositoryConfiguration(), 'url: "https://pkg.freesense.example/2.0"')
	&& str_contains($pkg->repositoryConfiguration(), 'signature_type: "fingerprints"')
	&& str_contains($pkg->repositoryConfiguration(), 'fingerprints: "/usr/share/keys/freesense"'), 'A network repository is verified against a pinned key.');
checkPipe($pkg->keyFiles() === ['/usr/share/keys/freesense/trusted/freesense' => "function: sha256
fingerprint: $fingerprint
"], 'The trusted key file is written under the target root.');
$local = new PackageInstaller('/mnt', 'file:///media/repo');
checkPipe(str_contains($local->repositoryConfiguration(), 'signature_type: "none"') && $local->keyFiles() === [], 'A repository on the media itself may be unsigned.');
foreach ([fn() => new PackageInstaller('/mnt', 'https://pkg.freesense.example/2.0'), fn() => new PackageInstaller('/mnt', 'file:///media/repo', fingerprint: 'ABC'),
	fn() => new PackageInstaller('/mnt', 'https://pkg.freesense.example/2.0', fingerprint: strtoupper($fingerprint))] as $make) {
	try {
		$make();
		throw new RuntimeException('An unsigned network repository or a malformed fingerprint must be refused.');
	} catch (InvalidArgumentException) {
	}
}
refusesConfig(['repository' => 'https://pkg.freesense.example/2.0'] + $input, 'An https repository without a fingerprint.');
$signed = InstallConfiguration::fromArray(['repository' => 'https://pkg.freesense.example/2.0', 'fingerprint' => $fingerprint] + $input);
checkPipe($signed->fingerprint === $fingerprint, 'A signed repository configuration.');
$lines = array_map(static fn($s) => $s->line(), $pkg->steps());
checkPipe(
	in_array(
	'pkg-static --rootdir /mnt --repo-conf-dir /tmp/fs-repos -o IGNORE_OSVERSION=yes -o ABI=FreeBSD:16:amd64 install -y -r FreeSense FreeBSD-set-minimal FreeBSD-kernel-freesense',
	$lines, true), 'The install command.');
checkPipe(str_contains($lines[2], ' install -F -y '), 'Packages are downloaded before they are installed.');

// Target files: modes, names, console choices, the private handoff.
$plan = StoragePlan::for(new \FreeSense\Installer\StorageRequest(['da0' => 16 * $gib], 'uefi', 'zfs', 'stripe', 0, 'zroot'));
$target = new TargetConfiguration($plan, FirstBootSettings::fromArray($settings), $config->adminHash, 'uefi', 'both');
$files = $target->files('0d1e2f30-4a5b-4c6d-8e7f-0a1b2c3d4e5f');
checkPipe($files['/etc/rc.conf'][1] === $files['/etc/rc.conf'][1] && str_contains($files['/etc/rc.conf'][1], 'hostname="edge.home.arpa"')
	&& str_contains($files['/etc/rc.conf'][1], 'zfs_enable="YES"')
	&& str_contains($files['/etc/rc.conf'][1], 'freesense_config_enable="YES"') && str_contains($files['/etc/rc.conf'][1], 'pf_enable="NO"'), 'rc.conf.');
checkPipe(str_contains($files['/boot/loader.conf'][1], 'debug.debugger_on_panic="0"'), 'The installed appliance reboots after panic.');
checkPipe(str_contains($files['/boot/loader.conf'][1], 'zfs_load="YES"') && str_contains($files['/boot/loader.conf'][1], 'console="efi,comconsole"')
	&& !str_contains($files['/boot/loader.conf'][1], 'vfs.root.mountfrom'), 'loader.conf for ZFS: the root follows the boot environment.');
checkPipe($files['/etc/fstab'][0] === 0644 && $files['/etc/hostid'][1] === "0d1e2f30-4a5b-4c6d-8e7f-0a1b2c3d4e5f\n", 'fstab and host id.');
$handoff = TargetConfiguration::CONFIG_DIRECTORY . '/provision-pending';
checkPipe($files["$handoff/settings"][0] === 0600 && $files["$handoff/admin_password_hash"][0] === 0600
	&& $files["$handoff/admin_password_hash"][1] === $config->adminHash, 'The handoff files are private.');
checkPipe(FirstBootSettings::fromJson($files["$handoff/settings"][1])->hostname === 'edge', 'The handoff settings parse.');
foreach (['video' => ['uefi' => 'efi', 'bios' => 'vidconsole'], 'serial' => ['uefi' => 'comconsole', 'bios' => 'comconsole']] as $console => $byFirmware) {
	foreach ($byFirmware as $fw => $expected) {
		$loader = (new TargetConfiguration($plan, FirstBootSettings::fromArray($settings), $config->adminHash, $fw, $console))->loader();
		checkPipe($loader['console'] === $expected, "Console $console on $fw.");
		checkPipe(isset($loader['comconsole_speed']) === ($console === 'serial'), "Serial speed only when serial is used ($console).");
	}
}
$ttys =
	"console\tnone\tunknown\toff secure\nttyv0\t\"/usr/libexec/getty Pc\"\txterm\ton secure\nttyv1\t\"/usr/libexec/getty Pc\"\txterm\ton secure\nttyu0\t\"/usr/libexec/getty 3wire\"\tvt100\tonifconsole secure\nttyu1\t\"/usr/libexec/getty 3wire\"\tvt100\ton secure\n# comment stays\n";
$new = TargetConfiguration::ttys($ttys);
checkPipe(str_contains($new, "ttyv0\t\"/usr/local/sbin/freesense-console\"\tvt100\ton secure")
	&& str_contains($new, "ttyu0\t\"/usr/local/sbin/freesense-console\"\tvt100\tonifexists secure")
	&& str_contains($new, "ttyv1\tnone\tunknown\toff\n") && str_contains($new, "ttyu1\tnone\tunknown\toff\n") && str_contains($new, '# comment stays'), 'The terminal table.');
checkPipe(substr_count($new, "cuau0\tnone\tunknown\toff secure\n") === 1 && TargetConfiguration::ttys($new) === $new,
	'The serial console runs login on cuau0, which must be secure for uid 0 (maintenance shell on a serial console).');
foreach (['password' => 'x', 'version' => 'a b'] as $what => $_) {
	try {
		new TargetConfiguration($plan, FirstBootSettings::fromArray($settings), $what === 'password' ? 'not-a-hash' : $config->adminHash, 'uefi',
			'both', $what === 'version' ? 'a b' : '2.0');
		throw new RuntimeException("A bad $what must be refused.");
	} catch (InvalidArgumentException) {
	}
}

// The whole run on a temporary root with a recording runner.
$root = sys_get_temp_dir() . '/fs-install-' . bin2hex(random_bytes(4));
mkdir("$root/etc", 0755, true);
file_put_contents("$root/etc/ttys", $ttys);
$recorded = [];
$runner = new PlanRunner(static function (array $argv) use (&$recorded): array {
	$recorded[] = implode(' ', $argv);
	return [0, ''];
});
$storage = $config->storageRequest(['da0' => 16 * $gib], 'uefi');
(new Installation($config, $storage, $root, $runner, "$root/repos"))->run();
$first = array_search('gpart create -s gpt da0', $recorded, true);
$install = array_search(true, array_map(static fn(string $l): bool => str_contains($l, ' install -y '), $recorded), true);
$lock = array_search("pw -R $root lock root", $recorded, true);
$boot = array_search("cp $root/boot/loader.efi /tmp/fs-esp0/EFI/BOOT/BOOTX64.EFI", $recorded, true);
checkPipe($first !== false && $install !== false && $lock !== false && $boot !== false && $first < $install && $install < $lock && $lock < $boot,
	'Order: partition, packages, accounts, boot files.');
checkPipe(end($recorded) === "umount $root", 'The disks are released last.');
checkPipe(is_file("$root/etc/fstab") && decoct(fileperms("$root/etc/rc.conf") & 0777) === '644', 'Files are written.');
checkPipe(decoct(fileperms("$root" . TargetConfiguration::CONFIG_DIRECTORY) & 0777) === '700'
	&& decoct(fileperms("$root$handoff/settings") & 0777) === '600', 'The handoff is private.');
checkPipe(str_contains((string)file_get_contents("$root/etc/ttys"), 'freesense-console'), 'The console is installed.');
checkPipe(is_file("$root/repos/FreeSense.conf"), 'The repository file is written.');
checkPipe(trim((string)file_get_contents("$root/etc/version")) === TargetConfiguration::DEFAULT_VERSION, 'A medium without a build ID leaves the default version.');
$buildFile = sys_get_temp_dir() . '/fs-build-' . bin2hex(random_bytes(4));
file_put_contents($buildFile, "2.0.0-dev.20261202.28\n");
$buildRoot = sys_get_temp_dir() . '/fs-install-build-' . bin2hex(random_bytes(4));
mkdir("$buildRoot/etc", 0755, true);
file_put_contents("$buildRoot/etc/ttys", $ttys);
(new Installation($config, $storage, $buildRoot, $runner, "$buildRoot/repos", buildFile: $buildFile))->run();
checkPipe(trim((string)file_get_contents("$buildRoot/etc/version")) === '2.0.0-dev.20261202.28', 'The installed system reports the build ID of the medium.');
unlink($buildFile);
$signedRoot = sys_get_temp_dir() . '/fs-install-signed-' . bin2hex(random_bytes(4));
mkdir("$signedRoot/etc", 0755, true);
(new Installation($signed, $signed->storageRequest(['da0' => 16 * $gib], 'uefi'), $signedRoot,
	new PlanRunner(static fn(array $argv): array => [0, '']), "$signedRoot/repos"))->run();
checkPipe(is_file("$signedRoot/usr/share/keys/freesense/trusted/freesense")
	&& str_contains((string)file_get_contents("$signedRoot/repos/FreeSense.conf"), 'fingerprints'),
	'A signed install writes the key before any package is fetched.');

// A failing package step still releases the disks and reports the first failure.
$recorded = [];
$failing = new PlanRunner(static function (array $argv) use (&$recorded): array {
	$recorded[] = implode(' ', $argv);
	return [str_contains(implode(' ', $argv), ' install -y ') ? 1 : 0, 'no network'];
});
try {
	(new Installation($config, $storage, $root, $failing, "$root/repos"))->run();
	throw new RuntimeException('A failed install must raise.');
} catch (RuntimeException $error) {
	checkPipe(str_contains($error->getMessage(), 'Install the packages'), 'The first failure is reported.');
}
checkPipe(end($recorded) === "umount $root", 'The disks are released after a failure.');
checkPipe(!in_array("pw -R $root lock root", $recorded, true), 'Nothing after the failure runs.');
// An installation from a saved configuration: no settings or password handoff, the configuration itself is written.
$saved = str_replace('<system>', '<system><hostname>vault</hostname><domain>lab.test</domain>', \FreeSense\Config\ConfigurationStore::INITIAL_XML);
$restoreInput = ['storage' => ['disks' => ['da0'], 'filesystem' => 'ufs', 'swap' => 0], 'restore_configuration' => $saved, 'repository' => 'file:///media/repo'];
$restored = InstallConfiguration::fromArray($restoreInput);
checkPipe($restored->settings === null && $restored->adminHash === null && $restored->fullName() === 'vault.lab.test', 'A saved configuration needs no settings or password.');
refusesConfig($restoreInput + ['admin_password' => 'correct horse battery'], 'A saved configuration with a password.');
refusesConfig($restoreInput + ['settings' => $settings], 'A saved configuration with settings.');
refusesConfig(['restore_configuration' => '<not-a-configuration/>'] + $restoreInput, 'An invalid saved configuration.');
refusesConfig(array_diff_key($restoreInput, ['restore_configuration' => 1]), 'Neither settings nor a saved configuration.');
$restoreTarget = new TargetConfiguration($plan, null, null, 'uefi', 'both', restoreXml: $saved);
$restoreFiles = $restoreTarget->files('0d1e2f30-4a5b-4c6d-8e7f-0a1b2c3d4e5f');
checkPipe($restoreFiles[TargetConfiguration::CONFIG_DIRECTORY . '/config.xml'] === [0600, $saved]
	&& $restoreFiles[TargetConfiguration::CONFIG_DIRECTORY . '/restore-pending'][0] === 0600 && !isset($restoreFiles["$handoff/settings"])
	&& !isset($restoreFiles["$handoff/admin_password_hash"]), 'The saved configuration is written privately and no handoff exists.');
checkPipe(str_contains($restoreFiles['/etc/rc.conf'][1], 'hostname="vault.lab.test"'), 'The host name comes from the saved configuration.');
foreach ([[FirstBootSettings::fromArray($settings), null], [null, $config->adminHash]] as [$mixedSettings, $mixedHash]) {
	try {
		new TargetConfiguration($plan, $mixedSettings, $mixedHash, 'uefi', 'both', restoreXml: $saved);
		throw new RuntimeException('Settings together with a saved configuration must be refused.');
	} catch (InvalidArgumentException) {
	}
}
// A signed medium: its key verifies the repository on the medium, and the installed system keeps it.
$mediaFolder = str_replace('\\', '/', (string)tempnam(sys_get_temp_dir(), 'fs20-media'));
unlink($mediaFolder);
mkdir($mediaFolder);
$mediaKey = "$mediaFolder/pkg.pub";
file_put_contents($mediaKey, "\x30\x5epkgecc binary key");
foreach (\FreeSense\Installer\PackageInstaller::TRUST_FILES as $trustName) {
	file_put_contents("$mediaFolder/$trustName", "trust $trustName\n");
}
$key = \FreeSense\Installer\PackageInstaller::mediaKey('file:///media/repo', null, $mediaKey);
$signed = new \FreeSense\Installer\PackageInstaller('/mnt', 'file:///media/repo', publicKey: $key);
checkPipe($key === $mediaKey && str_contains($signed->repositoryConfiguration(), 'signature_type: "pubkey"')
	&& str_contains($signed->repositoryConfiguration(), "pubkey: \"$mediaKey\"")
	&& $signed->keyFiles() === [\FreeSense\Installer\PackageInstaller::MEDIA_KEY => "\x30\x5epkgecc binary key",
		'/usr/share/keys/freesense/root.pub' => "trust root.pub\n", '/usr/share/keys/freesense/root.json' => "trust root.json\n",
		'/usr/share/keys/freesense/root.json.sig' => "trust root.json.sig\n"], 'The signed installer medium installs its key and the trust root.');
checkPipe(\FreeSense\Installer\PackageInstaller::mediaKey('file:///repo', null, $mediaKey) === null
	&& \FreeSense\Installer\PackageInstaller::mediaKey('file:///media/repo', str_repeat('a', 64), $mediaKey) === null
	&& \FreeSense\Installer\PackageInstaller::mediaKey('file:///media/repo', null, $mediaKey . '.missing') === null
	&& str_contains((new \FreeSense\Installer\PackageInstaller('/mnt', 'file:///media/repo'))->repositoryConfiguration(), 'signature_type: "none"'),
	'Only the medium repository is verified with the medium key.');
checkPipe($signed->installedRepositoryFiles() === $signed->keyFiles(), 'A signed medium without an Optional snapshot installs only its key.');
$digest = str_repeat('b', 64);
file_put_contents($mediaKey . '.optional', $digest);
$optionalConfig = $signed->installedRepositoryFiles()[\FreeSense\Installer\PackageInstaller::OPTIONAL_CONFIGURATION];
checkPipe(str_contains($optionalConfig, "https://pkg2.freesense.org/v2/optional/$digest/amd64/")
	&& str_contains($optionalConfig, 'signature_type: "pubkey"')
	&& str_contains($optionalConfig, 'pubkey: "' . \FreeSense\Installer\PackageInstaller::MEDIA_KEY . '"'),
	'The installed Optional repository uses the published snapshot and the installed signing key.');
checkPipe((new \FreeSense\Installer\PackageInstaller('/mnt', 'file:///media/repo'))->installedRepositoryFiles() === [],
	'An unsigned medium installs no remote profile.');
file_put_contents($mediaKey . '.optional', $digest . "\n");
try {
	$signed->installedRepositoryFiles();
	throw new RuntimeException('An invalid snapshot marker was accepted.');
} catch (InvalidArgumentException) {
}
unlink($mediaKey . '.optional');
unlink("$mediaFolder/root.json");
try {
	$signed->keyFiles();
	throw new LogicException('A signed medium without its trust root was accepted.');
} catch (RuntimeException $error) {
	checkPipe(str_contains($error->getMessage(), 'root.json'), 'A signed medium without the trust root is refused.');
}
foreach (array_merge(['pkg.pub'], \FreeSense\Installer\PackageInstaller::TRUST_FILES) as $trustName) {
	@unlink("$mediaFolder/$trustName");
}
rmdir($mediaFolder);
// Installer media: the consoles start the installer, the second terminal keeps a login.
$mediaTtys = \FreeSense\Installer\InstallerMedia::ttys($ttys);
checkPipe(str_contains($mediaTtys, "ttyv0	\"" . \FreeSense\Installer\InstallerMedia::COMMAND . "\"	vt100	on secure")
	&& str_contains($mediaTtys, "ttyu0	\"" . \FreeSense\Installer\InstallerMedia::COMMAND . "\"")
	&& str_contains($mediaTtys, 'ttyv1 "/usr/libexec/getty Pc"') === false && str_contains($mediaTtys, "ttyv1	\"/usr/libexec/getty Pc\"") && str_contains($mediaTtys, "ttyu1	none	unknown	off
"), 'The installer medium terminal table.');
$mediaLoader = \FreeSense\Installer\InstallerMedia::loader('bios');
checkPipe($mediaLoader['console'] === 'vidconsole,comconsole' && $mediaLoader['kern.vt.color.3.rgb'] === '255,138,0'
	&& \FreeSense\Installer\InstallerMedia::loader('uefi')['console'] === 'efi,comconsole', 'The installer medium loader settings.');
$media = \FreeSense\Installer\InstallerMedia::files('FREESENSE_INSTALL', $ttys);
checkPipe(array_keys($media) === ['/etc/fstab', '/boot/loader.conf', '/etc/rc.conf', '/etc/ttys', '/etc/syslog.conf'] && $media['/etc/ttys'] === $mediaTtys
	&& str_contains($media['/etc/fstab'], "/dev/iso9660/FREESENSE_INSTALL	/	cd9660	ro") && str_contains($media['/etc/fstab'], "tmpfs	/var	tmpfs")
	&& str_contains($media['/boot/loader.conf'], 'vfs.root.mountfrom="cd9660:/dev/iso9660/FREESENSE_INSTALL"')
	&& !preg_match('/^console=/m', $media['/boot/loader.conf']) && str_contains($media['/etc/rc.conf'], 'freesense_config_enable="NO"'),
	'The hybrid installer medium files.');
checkPipe(!str_contains($media['/etc/syslog.conf'], '/dev/console') && str_contains($mediaTtys, "ttyu0	\"" . \FreeSense\Installer\InstallerMedia::COMMAND . "\"	vt100	onifexists secure"),
	'Installer log messages stay off the full-screen console, and a missing serial port does not respawn the installer.');
// Every FreeSense service is off on the medium, so a new one cannot start there unnoticed.
foreach (glob(dirname(__DIR__) . '/src/usr/local/etc/rc.d/freesense_*') ?: [] as $script) {
	checkPipe(preg_match('/^rcvar=(\w+_enable)$/m', (string)file_get_contents($script), $rcvar) === 1
		&& str_contains($media['/etc/rc.conf'], $rcvar[1] . '="NO"'), basename($script) . ' is not switched off on the medium.');
}
// The scponly package's rc script has no default: without one rc warns at every boot and the boot screen reports it.
checkPipe(str_contains($files['/etc/rc.conf'][1], 'scponlyc_enable="NO"') && str_contains($media['/etc/rc.conf'], 'scponlyc_enable="NO"'), 'scponlyc default.');
echo "Installer pipeline passed configuration validation, packages, target files, console, handoff, ordering and failure cleanup.\n";
