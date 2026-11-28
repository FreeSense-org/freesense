<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigLineage;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\UsbSettings;
use FreeSense\Installer\ConfigRecovery;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakeSystemFacts.php';

function checkRecover(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

// Lineage: the root element and version decide, nothing else in the file.
$native = ConfigLineage::detect(ConfigurationStore::INITIAL_XML);
checkRecover($native['product'] === 'FreeSense' && $native['version'] === ConfigurationDocument::FORMAT && $native['usable'], 'A 2.0 configuration.');
$old = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/default-config.xml');
$legacy = ConfigLineage::detect($old);
checkRecover($legacy['product'] === 'FreeSense' && $legacy['version'] === '24.5' && $legacy['usable'], 'A 1.2 configuration.');
$pf = str_replace(['<freesense>', '</freesense>'], ['<pfsense>', '</pfsense>'], $old);
$pfDetected = ConfigLineage::detect($pf);
checkRecover($pfDetected['product'] === 'pfSense' && $pfDetected['usable'] && str_contains($pfDetected['note'], 'not imported'), 'A pfSense configuration.');
$opnXml = '<?xml version="1.0"?><opnsense><version>24.7</version><system/></opnsense>';
$opn = ConfigLineage::detect($opnXml);
checkRecover($opn['product'] === 'OPNsense' && !$opn['usable'], 'OPNsense is recognised and refused.');
foreach (['', 'not xml', '<other/>', "<!DOCTYPE x [<!ENTITY a 'b'>]><pfsense/>", "<pfsense>\0</pfsense>"] as $bad) {
	checkRecover(ConfigLineage::detect($bad)['product'] === 'unknown', 'Unknown or unsafe input: ' . substr($bad, 0, 12));
}
// A pfSense file goes through the same importer and reports what it left out.
$converted = UsbSettings::convert($pf);
checkRecover(str_starts_with($converted['report']['source'], 'pfSense 24.5') && str_contains($converted['xml'], 'format="2.0"')
	&& $converted['report']['imported'] !== [], 'A pfSense configuration is converted.');
try {
	UsbSettings::convert($opnXml);
	throw new RuntimeException('An OPNsense configuration must be refused.');
} catch (InvalidArgumentException $error) {
	checkRecover(str_contains($error->getMessage(), 'OPNsense'), 'The refusal names the product.');
}

// Recovery from disks: canned commands, "mounting" copies a fixture tree into the requested directory.
$temporary = sys_get_temp_dir() . '/fs-recover-test-' . bin2hex(random_bytes(4));
mkdir($temporary, 0700);
$log = [];
$ufsTree = ['cf/conf/freesense/config.xml' => ConfigurationStore::INITIAL_XML, 'cf/conf/config.xml' => $pf];
$zfsTree = ['conf/freesense/config.xml' => $old];
$mounted = [];
$put = static function (string $directory, array $tree): void {
	foreach ($tree as $path => $content) {
		@mkdir(dirname("$directory/$path"), 0700, true);
		file_put_contents("$directory/$path", $content);
	}
};
$clear = static function (string $directory): void {
	foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($directory, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $entry) {
		$entry->isDir() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
	}
};
$runner = static function (array $argv) use (&$log, &$mounted, $ufsTree, $zfsTree, $put, $clear): array {
	$cmd = implode(' ', $argv);
	$log[] = $cmd;
	if ($cmd === '/sbin/mount -p') return [0, "/dev/gpt/rootfs\t/\tufs\trw\t1\t1\n"];
	if ($cmd === '/sbin/geom label status -s') return [0, "     gpt/rootfs     N/A  da2p2\n"];
	if ($cmd === '/sbin/gpart show -p da0') return [0, "=>  40  100  da0  GPT  (1G)\n  40  50  da0p1  efi  (25M)\n  90  10  da0p2  freebsd-ufs  (5M)\n"];
	if ($cmd === '/sbin/gpart show -p da1') return [0, "=>  40  100  da1  GPT  (1G)\n  40  100  da1p1  freebsd-zfs  (50M)\n"];
	if ($cmd === '/usr/sbin/fstyp /dev/da0p1') return [1, ''];
	if ($cmd === '/usr/sbin/fstyp /dev/da0p2') return [0, "ufs\n"];
	if ($cmd === '/usr/sbin/fstyp /dev/da1p1') return [1, ''];
	if (preg_match('#^/sbin/mount -t ufs -o ro,noexec,nosuid /dev/da0p2 (\S+)$#', $cmd, $m)) {
		$put($m[1], $ufsTree);
		$mounted[$m[1]] = true;
		return [0, ''];
	}
	if (preg_match('#^/sbin/umount (\S+)$#', $cmd, $m)) {
		$clear($m[1]);
		unset($mounted[$m[1]]);
		return [0, ''];
	}
	if ($cmd === '/sbin/zpool import -d /dev') return [0, "   pool: tank\n     id: 1\n  state: ONLINE\n"];
	if (preg_match('#^/sbin/zpool import -N -f -o readonly=on -R (\S+) tank$#', $cmd, $m)) {
		$mounted[$m[1]] = true;
		$put($m[1], $zfsTree);
		return [0, ''];
	}
	if ($cmd === '/sbin/zfs list -H -o name -t filesystem -r tank') return [0, "tank\ntank/ROOT\ntank/ROOT/default\ntank/home\n"];
	if ($cmd === '/sbin/zfs mount -o ro,noexec,nosuid tank/ROOT/default') return [0, ''];
	if ($cmd === '/sbin/zfs get -H -o value mountpoint tank/ROOT/default') return [0, array_key_last($mounted) . "\n"];
	if (str_starts_with($cmd, '/sbin/zpool export')) {
		$clear((string)array_key_last($mounted));
		array_pop($mounted);
		return [0, ''];
	}
	return [0, ''];
};
$found = (new ConfigRecovery($runner, $temporary, new FakeSystemFacts(['kern.disks' => 'da0 da1 da2'])))->scan();
$sources = array_map(static fn(array $f): string => $f['source'] . ' ' . $f['path'] . ' ' . $f['product'], $found);
checkRecover(in_array('da0p2 (UFS) cf/conf/freesense/config.xml FreeSense', $sources, true)
	&& in_array('da0p2 (UFS) cf/conf/config.xml pfSense', $sources, true), 'UFS candidates are found: ' . implode('|', $sources));
checkRecover(in_array('tank (ZFS default) conf/freesense/config.xml FreeSense', $sources, true), 'ZFS candidates are found: ' . implode('|', $sources));
checkRecover($mounted === [], 'Every mount and pool is given back.');
checkRecover((new ConfigRecovery($runner, $temporary, new FakeSystemFacts()))->scan() === [] && $mounted === [], 'No kern.disks value means nothing is scanned.');
checkRecover(!in_array('/usr/sbin/fstyp /dev/da2p2', $log, true) && !in_array('/sbin/gpart show -p da2', $log, true),
	'A disk with a mounted file system (the installer medium) is never touched.');
checkRecover(array_filter($log, static fn(string $c): bool => str_contains($c, 'mount') && str_contains($c, ' rw')) === [], 'Nothing is ever mounted writable.');
checkRecover(glob($temporary . '/fs-recover-*') === [], 'Temporary mount directories are removed.');
echo "Config recovery passed lineage detection, pfSense conversion, OPNsense refusal, UFS and ZFS discovery, read-only mounts and cleanup.\n";
