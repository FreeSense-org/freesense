<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Console\UsbSettingsFlow;
use FreeSense\Config\SettingsBundle;
use FreeSense\Config\UsbKey;
use FreeSense\Config\UsbSettings;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakeSystemFacts.php';

function checkUsb(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function usbRefuses(callable $call, string $message): void {
	try {
		$call();
	} catch (InvalidArgumentException | RuntimeException) {
		return;
	}
	throw new RuntimeException($message);
}

$low = 100000;
$xml = '<freesense format="2.0"><system><hostname>fw</hostname></system></freesense>';

// The transfer file: encrypted, readable header, authenticated.
$bundle = SettingsBundle::seal($xml, 'correct horse', 'fw.home.arpa', '2026-11-23T20:00:00+00:00', '2.0', $low);
checkUsb(SettingsBundle::isBundle($bundle) && !str_contains($bundle, 'hostname') && !str_contains($bundle, 'fw</'), 'The configuration is not readable in the file.');
checkUsb(SettingsBundle::describe($bundle) === ['host' => 'fw.home.arpa', 'created' => '2026-11-23T20:00:00+00:00', 'format' => '2.0'],
	'The header can be read without the passphrase.');
checkUsb(SettingsBundle::open($bundle, 'correct horse') === $xml, 'The right passphrase opens it.');
usbRefuses(fn() => SettingsBundle::open($bundle, 'wrong horse!!'), 'A wrong passphrase must fail.');
usbRefuses(fn() => SettingsBundle::open(str_replace('fw.home.arpa', 'evil.example', $bundle), 'correct horse'), 'A changed header must fail.');
$lines = explode("\n", $bundle);
$lines[2] = ($lines[2][0] === 'A' ? 'B' : 'A') . substr($lines[2], 1);
usbRefuses(fn() => SettingsBundle::open(implode("\n", $lines), 'correct horse'), 'A changed body must fail.');
usbRefuses(fn() => SettingsBundle::seal($xml, 'short', 'fw', 'now', '2.0', $low), 'A short passphrase is refused.');
usbRefuses(fn() => SettingsBundle::open('not a bundle', 'x'), 'Other files are refused.');
usbRefuses(fn() => SettingsBundle::open(preg_replace('/"iterations":\d+/', '"iterations":1', $bundle) ?? '', 'correct horse'), 'A weak key setting is refused.');
usbRefuses(fn() => SettingsBundle::open(preg_replace('/"iterations":\d+/', '"iterations":999999999', $bundle) ?? '', 'correct horse'), 'An absurd key setting is refused.');
checkUsb(SettingsBundle::seal($xml, 'correct horse', 'fw', 'now', '2.0', $low) !== $bundle, 'Each file has its own salt and nonce.');

// Detection from canned FreeBSD output.
$gib = 1024 ** 3;
$info = static fn(string $name, int $bytes, string $attachment, string $model): string => "$name\n\t512\t# sectorsize\n\t$bytes\t# mediasize in bytes\n\t" . intdiv($bytes, 512)
	. "\t# mediasize in sectors\n\t0\t# stripesize\n\t0\t# stripeoffset\n\t$model\t# Disk descr.\n\t\t# Disk ident.\n\t$attachment\t# Attachment\n";
$canned = static function (array $argv) use ($gib, $info): array {
	$cmd = implode(' ', $argv);
	return [0, match (true) {
		str_starts_with($cmd, '/sbin/mount -p') => "/dev/gpt/rootfs\t/\tufs\trw\t1\t1\n/dev/da5s1\t/media\tmsdosfs\trw\t0\t0\n",
		str_starts_with($cmd, '/usr/sbin/diskinfo -v da0') => $info('da0', 32 * $gib, 'mpt0', 'VMware Virtual S'),
		str_starts_with($cmd, '/usr/sbin/diskinfo -v da1') => $info('da1', 14 * $gib, 'umass-sim0', 'SanDisk Cruzer'),
		str_starts_with($cmd, '/usr/sbin/diskinfo -v da2') => $info('da2', 64 * $gib, 'umass-sim1', 'Samsung Flash'),
		str_starts_with($cmd, '/usr/sbin/diskinfo -v da3') => $info('da3', 1024 * 512, 'umass-sim2', 'Tiny'),
		str_starts_with($cmd, '/usr/sbin/diskinfo -v da4') => $info('da4', 4 * $gib, 'umass-sim3', 'Blank key'),
		str_starts_with($cmd, '/usr/sbin/diskinfo -v da5') => $info('da5', 8 * $gib, 'umass-sim4', 'In use'),
		str_starts_with($cmd, '/usr/sbin/diskinfo -v da6') => $info('da6', 8 * $gib, 'mpt1', 'Second internal'),
		$cmd === '/sbin/gpart show -p da1' => "=>      63  29360064  da1  MBR  (14G)\n        63  29360001  da1s1  fat32  (14G)\n",
		$cmd === '/sbin/gpart show -p da2' => "=>      40  134217648  da2  GPT  (64G)\n        40  134217648  da2p1  ms-basic-data  (64G)\n",
		$cmd === '/usr/sbin/fstyp /dev/da1s1' => "msdosfs\n",
		$cmd === '/usr/sbin/fstyp /dev/da2p1' => "ntfs\n",
		$cmd === '/usr/sbin/fstyp /dev/da4' => '',
		default => '',
	}];
};
$found = (new UsbKey($canned, facts: new FakeSystemFacts(['kern.disks' => 'da6 da5 da4 da3 da2 da1 da0'])))->scan();
$byDisk = array_column($found, null, 'disk');
checkUsb((new UsbKey($canned, facts: new FakeSystemFacts()))->scan() === [], 'No kern.disks value means no disks are offered.');
checkUsb(array_keys($byDisk) === ['da1', 'da2', 'da3', 'da4'],
	'Only unused USB disks are offered, never internal disks or a key already in use: ' . implode(',', array_keys($byDisk)));
checkUsb($byDisk['da1']['state'] === 'ready' && $byDisk['da1']['device'] === '/dev/da1s1' && $byDisk['da1']['filesystem'] === 'msdosfs'
	&& $byDisk['da1']['model'] === 'SanDisk Cruzer', 'A FAT32 key is ready, on its partition.');
checkUsb($byDisk['da2']['state'] === 'unsupported' && $byDisk['da2']['filesystem'] === 'ntfs'
	&& str_contains($byDisk['da2']['reason'], 'not supported') && str_contains($byDisk['da2']['reason'], 'FAT32'),
	'An NTFS key is refused with advice.');
checkUsb($byDisk['da3']['state'] === 'unsupported' && str_contains($byDisk['da3']['reason'], 'too small'), 'A tiny key is refused.');
checkUsb($byDisk['da4']['state'] === 'unsupported' && str_contains($byDisk['da4']['reason'], 'no file system'), 'A blank key is refused with advice.');

// Mounting, files and the safety of names. A temporary directory stands in for the mounted key.
$temporary = sys_get_temp_dir() . '/fs-usb-test-' . bin2hex(random_bytes(4));
mkdir($temporary, 0700, true);
$commands = [];
$runner = static function (array $argv) use (&$commands): array {
	$commands[] = $argv;
	return [0, ''];
};
$key = new UsbKey($runner, $temporary);
$directory = $key->mount('/dev/da1s1', 'msdosfs', true);
checkUsb(end($commands) === ['/sbin/mount', '-t', 'msdosfs', '-o', 'rw,sync,noexec,nosuid', '/dev/da1s1', $directory] && is_dir($directory),
	'A key is mounted without execute or set-user-id, with a plain argument list.');
$key->mount('/dev/da1s1', 'msdosfs', false) && checkUsb(in_array('ro,noexec,nosuid', end($commands), true), 'A key to read from is mounted read-only.');
foreach ([['/dev/da1s1; reboot', 'msdosfs'], ['/dev/md0', 'msdosfs'], ['/dev/da1', 'ntfs'], ['da1', 'msdosfs'], ['/dev/../etc/passwd', 'ufs']] as [$device, $type]) {
	usbRefuses(fn() => $key->mount($device, $type, false), "Refuse $device.");
}
$name = $key->write($directory, 'freesense-fw-20261123-200000.fsc', $bundle);
checkUsb($name === 'FreeSense/freesense-fw-20261123-200000.fsc' && is_file("$directory/FreeSense/freesense-fw-20261123-200000.fsc")
	&& glob("$directory/FreeSense/.*.part") === [], 'Written through a temporary name, which is gone.');
file_put_contents("$directory/config.xml", '<freesense/>');
file_put_contents("$directory/notes.txt", 'ignore me');
file_put_contents("$directory/bad name!.xml", 'x');
file_put_contents("$directory/empty.xml", '');
@symlink('/etc/passwd', "$directory/link.xml");
$files = $key->files($directory);
$paths = array_column($files, 'path');
sort($paths);
checkUsb($paths === ['FreeSense/freesense-fw-20261123-200000.fsc', 'config.xml'],
	'Only settings files are listed: no other types, odd names, empty files or links: ' . implode(',', $paths));
checkUsb($key->read($directory, 'config.xml') === '<freesense/>', 'A file is read from the key.');
foreach (['../etc/passwd', '/etc/passwd', 'FreeSense/../../x.xml', 'link.xml.txt', 'a/b.xml', "x\0.xml", 'FreeSense/FreeSense/x.xml'] as $path) {
	usbRefuses(fn() => $key->read($directory, $path), "Refuse path $path.");
}
$otherMount = $directory . '/other-mount';
mkdir($otherMount, 0700);
symlink($directory, $otherMount . '/FreeSense');
usbRefuses(fn() => $key->read($otherMount, 'FreeSense/config.xml'), 'A linked settings directory is never followed.');
unlink($otherMount . '/FreeSense');
rmdir($otherMount);
usbRefuses(fn() => $key->read($directory, 'link.xml'), 'A link on the key is never followed.');
foreach (['../x.fsc', 'x.sh', 'a/b.fsc', '.hidden.fsc', "x\n.fsc"] as $bad) {
	usbRefuses(fn() => $key->write($directory, $bad, 'x'), "Refuse name $bad.");
}
$key->unmount($directory);
checkUsb(end($commands)[0] === '/sbin/umount', 'The key is unmounted.');
usbRefuses(fn() => $key->unmount('/mnt'), 'Only our own mount directories are unmounted.');

// Export and import against a real store.
$root = sys_get_temp_dir() . '/fs-usb-store-' . bin2hex(random_bytes(4));
mkdir($root . '/cfg', 0700, true);
$store = new ConfigurationStore($root . '/cfg');
$store->initialize();
$original = $store->read();
$mounts = sys_get_temp_dir() . '/fs-usb-mounts-' . bin2hex(random_bytes(4));
mkdir($mounts, 0700, true);
$volume = ['device' => '/dev/da1s1', 'filesystem' => 'msdosfs'];
// One stable directory plays the key, whatever mount directory is made.
$keyDirectory = $mounts . '/the-key';
mkdir($keyDirectory, 0700);
$stable = new UsbKey(static function (array $argv) use ($keyDirectory): array {
	if ($argv[0] === '/sbin/mount') {
		$target = end($argv);
		@rmdir($target);
		symlink($keyDirectory, $target);
	}
	if ($argv[0] === '/sbin/umount') {
		@unlink(end($argv));
	}
	return [0, ''];
}, $mounts);
$settings = new UsbSettings($stable, $store, 'fw.home.arpa', static fn(): int => 1_800_000_000);
$written = $settings->export($volume, 'a good passphrase');
checkUsb(str_starts_with($written, 'FreeSense/freesense-fw-') && str_ends_with($written, '.fsc'), 'Export names the file by host and time: ' . $written);
$listed = $settings->files($volume);
checkUsb(count($listed) === 1 && $listed[0]['encrypted'] === true && $listed[0]['host'] === 'fw.home.arpa', 'The key lists the export with its host.');
usbRefuses(fn() => $settings->load($volume, $listed[0]['path'], null), 'An encrypted file needs a passphrase.');
usbRefuses(fn() => $settings->load($volume, $listed[0]['path'], 'not the passphrase'), 'A wrong passphrase fails.');
$loaded = $settings->load($volume, $listed[0]['path'], 'a good passphrase');
checkUsb($loaded['xml'] === $original && $loaded['report']['source'] === 'FreeSense 2.0', 'Import gives back exactly what was exported.');
// Change the store, then import: the change is undone and the replaced configuration stays in the history.
$store->editDocument(static function (DOMDocument $doc): void {
	$doc->documentElement->appendChild($doc->createElement('marker', 'changed'));
});
checkUsb(str_contains($store->read(), 'changed'), 'The store changed.');
$settings->apply($loaded);
checkUsb($store->read() === $original && count($store->recentBackups()) >= 1, 'Applying restores the export and keeps history.');
// A plain Development 1.2 file on the key is converted.
file_put_contents($keyDirectory . '/config.xml', file_get_contents(__DIR__ . '/fixtures/legacy-1.2/default-config.xml'));
$converted = $settings->load($volume, 'config.xml', null);
checkUsb(str_starts_with($converted['report']['source'], 'FreeSense 1.2') && str_contains($converted['xml'], 'format="2.0"')
	&& $converted['report']['imported'] !== [], 'A 1.2 config.xml on the key is converted.');
// A 1.2 encrypted download (the installer's "Import config" source) is listed as encrypted and needs its password.
// It sits in the FreeSense folder: the test key is a link, and the top level of a linked mount is not scanned.
file_put_contents($keyDirectory . '/FreeSense/old-backup.xml', "---- BEGIN config.xml ----
U2FsdGVkX19BQUFBQUFBQQ==
---- END config.xml ----
");
$old = array_column($settings->files($volume), null, 'path')['FreeSense/old-backup.xml'] ?? null;
checkUsb($old !== null && $old['encrypted'] === true, 'A 1.2 encrypted file is listed as encrypted.');
usbRefuses(fn() => $settings->load($volume, 'FreeSense/old-backup.xml', null), 'A 1.2 encrypted file needs a password.');
usbRefuses(fn() => $settings->load($volume, 'FreeSense/old-backup.xml', 'not the password'), 'A wrong password for a 1.2 encrypted file fails.');
unlink($keyDirectory . '/FreeSense/old-backup.xml');
// Garbage on the key is refused without touching the store.
file_put_contents($keyDirectory . '/config.xml', '<html>nope</html>');
usbRefuses(fn() => $settings->load($volume, 'config.xml', null), 'A file that is no configuration is refused.');
checkUsb($store->read() === $original, 'Refused files never change the store.');
// The operator flow, with scripted answers.
$ready = ['disk' => 'da1', 'device' => '/dev/da1s1', 'bytes' => 14 * $gib, 'model' => 'SanDisk Cruzer', 'filesystem' => 'msdosfs', 'label' => '',
	'state' => 'ready', 'reason' => ''];
$scanner = static function (array $volumes): UsbKey {
	return new UsbKey(static function (array $argv) use ($volumes): array {
		return [0, ''];
	});
};
final class FlowKey {
	public static function key(array $disks): UsbKey {
		$gib = 1024 ** 3;
		$runner = static function (array $argv) use ($disks, $gib): array {
			$cmd = implode(' ', $argv);
			if (preg_match('#^/usr/sbin/diskinfo -v (da\d+)$#', $cmd, $m)) {
				$d = $disks[$m[1]];
				return [0, "{$m[1]}\n\t512\t# sectorsize\n\t" . ($d[0] * $gib) . "\t# mediasize in bytes\n\t{$d[1]}\t# Disk descr.\n\tumass-sim0\t# Attachment\n"];
			}
			if (preg_match('#^/usr/sbin/fstyp /dev/(da\d+)$#', $cmd, $m)) return [0, $disks[$m[1]][2] . "\n"];
			return [0, ''];
		};
		return new UsbKey($runner, facts: new FakeSystemFacts(['kern.disks' => implode(' ', array_keys($disks))]));
	}
}
$flowFiles = $mounts . '/flow';
$answers = [];
$ask = static function (string $p) use (&$answers): ?string { return array_shift($answers); };
$askHidden = static function (string $p) use (&$answers): ?string { return array_shift($answers); };
$choose = static function (string $t, array $o) use (&$answers): ?string { $a = array_shift($answers); return $a === null || !isset($o[$a]) ? null : $a; };
$makeFlow = static fn(UsbKey $scan) => new UsbSettingsFlow($scan, $settings, $ask, $askHidden, $choose);
$flowScan = FlowKey::key(['da1' => [14, 'SanDisk Cruzer', 'msdosfs']]);
// The settings object works against the stable fake key; the flow only needs the scan to find a ready key.
$answers = ['export', 'a good passphrase', 'a good passphrase'];
$message = $makeFlow($flowScan)->run();
checkUsb(str_contains($message, 'saved to the USB key as FreeSense/freesense-fw-') && str_contains($message, 'remove it now'), 'Export through the flow: ' . $message);
$answers = ['export', 'a good passphrase', 'something else'];
checkUsb(str_contains($makeFlow($flowScan)->run(), 'passphrases differ'), 'Different passphrases write nothing.');
$answers = ['export', 'short', 'short'];
checkUsb(str_contains($makeFlow($flowScan)->run(), 'at least 8'), 'A short passphrase is explained.');
$answers = ['export', null];
checkUsb($makeFlow($flowScan)->run() === 'Cancelled.', 'Cancel at the passphrase.');
$answers = [null];
checkUsb($makeFlow($flowScan)->run() === 'Cancelled.', 'Cancel at the first choice.');
// Import: pick the newest file, passphrase, confirm.
$listing = $settings->files($volume);
$store->editDocument(static function (DOMDocument $doc): void {
	$doc->documentElement->appendChild($doc->createElement('marker', 'changed again'));
});
$answers = ['import', $listing[0]['path'], 'a good passphrase', 'IMPORT'];
$message = $makeFlow($flowScan)->run();
checkUsb(str_contains($message, 'imported') && str_contains($message, 'next startup') && !str_contains($store->read(), 'changed again'),
	'Import through the flow replaces the settings: ' . $message);
$store->editDocument(static function (DOMDocument $doc): void {
	$doc->documentElement->appendChild($doc->createElement('marker', 'keep me'));
});
$answers = ['import', $listing[0]['path'], 'a good passphrase', 'yes'];
checkUsb(str_contains($makeFlow($flowScan)->run(), 'Nothing was changed') && str_contains($store->read(), 'keep me'), 'Anything but IMPORT changes nothing.');
$answers = ['import', $listing[0]['path'], 'wrong wrong wrong'];
checkUsb(str_contains($makeFlow($flowScan)->run(), 'Wrong passphrase') && str_contains($store->read(), 'keep me'), 'A wrong passphrase is reported and nothing changes.');
// An installer reads the file without applying it.
$answers = [$listing[0]['path'], 'a good passphrase'];
$loaded = $makeFlow($flowScan)->load();
checkUsb($loaded['xml'] !== null && !str_contains($loaded['xml'], 'keep me') && str_contains($loaded['xml'], '<freesense')
	&& str_contains($loaded['message'], 'Settings found'), 'Load returns the configuration for an installation.');
$answers = [$listing[0]['path'], 'wrong wrong wrong'];
$loaded = $makeFlow($flowScan)->load();
checkUsb($loaded['xml'] === null && str_contains($loaded['message'], 'Wrong passphrase'), 'Load reports a wrong passphrase.');
checkUsb($makeFlow(FlowKey::key([]))->load()['xml'] === null, 'Load without a key.');
// Settings 2.0 cannot apply are shown, and only the typed confirmation continues without them.
$lossy = ['report' => ['unsupported' => array_map(static fn(int $n): string => "item $n", range(1, 8))]];
$shown = [];
$confirming = new UsbSettingsFlow($flowScan, $settings, static function (string $p) use (&$shown, &$answers): ?string { $shown[] = $p; return array_shift($answers); }, $askHidden, $choose);
$answers = ['', '', 'CONTINUE'];
checkUsb($confirming->acceptUnsupported($lossy['report']) && count($shown) === 3 && str_contains($shown[0], '- item 1') && str_contains($shown[1], '- item 8'), 'Every item is shown before confirming.');
$answers = ['', '', 'yes'];
checkUsb(!$confirming->acceptUnsupported($lossy['report']), 'Anything else changes nothing.');
$answers = [null];
checkUsb(!$confirming->acceptUnsupported($lossy['report']), 'Cancel changes nothing.');
// No key, an unsupported key, two keys.
checkUsb(str_contains($makeFlow(FlowKey::key([]))->run(), 'No USB key found'), 'No key inserted.');
$answers = [];
$message = $makeFlow(FlowKey::key(['da2' => [64, 'Samsung Flash', 'ntfs']]))->run();
checkUsb(str_contains($message, 'da2') && str_contains($message, 'ntfs') && str_contains($message, 'FAT32'), 'An unsupported key says why: ' . $message);
$answers = ['da3', 'export', 'a good passphrase', 'a good passphrase'];
$message = $makeFlow(FlowKey::key(['da1' => [14, 'One', 'msdosfs'], 'da3' => [8, 'Two', 'msdosfs']]))->run();
checkUsb(str_contains($message, 'saved to the USB key'), 'With two keys the operator picks one: ' . $message);
checkUsb(UsbSettingsFlow::label($ready) === 'da1  SanDisk Cruzer  FAT32, 14 GiB', 'Key label: ' . UsbSettingsFlow::label($ready));
echo "USB flow passed export, import, cancel, confirmation, wrong passphrase, no key, unsupported key and two keys.\n";

echo "USB settings passed the encrypted file, key detection and checks, safe mounting, file handling, export, import and 1.2 conversion.\n";
