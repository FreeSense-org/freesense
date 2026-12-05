<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Download and restore: full and per area, extra data, validation that keeps the appliance manageable, and the factory reset. */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Config\Backup\{BackupArea,BackupBuilder,BackupExtraData,BackupFile,ConfigurationRestore};
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\FactoryReset;
use FreeSense\Config\Import\ImportedConfiguration;
use FreeSense\Config\Import\NativeValidation;
use FreeSense\Config\SettingsBundle;
use FreeSense\Console\FactoryResetScreen;
use FreeSense\Http\Backup\BackupForm;
use FreeSense\Http\FormError;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function backupCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function backupRefused(Closure $call, string $part): void {
	try {
		$call();
	} catch (InvalidArgumentException | FormError | RuntimeException $error) {
		backupCheck(str_contains($error->getMessage(), $part), "Expected \"$part\", got: " . $error->getMessage());
		return;
	}
	throw new RuntimeException("Not refused: $part");
}

$work = sys_get_temp_dir() . '/fs-backup-test-' . bin2hex(random_bytes(6));
mkdir("$work/cfg", 0700, true);
mkdir("$work/root/etc/ssh", 0700, true);
$store = new ConfigurationStore("$work/cfg");
$hash = password_hash('not-a-real-password', PASSWORD_BCRYPT, ['cost' => 10]);
$factory = FactoryReset::configuration('em0', 'em1', $hash, $work);
$store->save($factory);

// The factory configuration is manageable, has its administrator and the default LAN rule.
$doc = ConfigurationDocument::parse($factory);
backupCheck(NativeValidation::managementError($doc) === null, 'Factory: ' . NativeValidation::managementError($doc));
backupCheck(str_contains($factory, '192.168.1.1') && str_contains($factory, 'Default allow LAN to any rule') && str_contains($factory, $hash), 'Factory content.');

// A plain full backup is the stored file; options add and remove what they say.
$builder = new BackupBuilder(new BackupExtraData("$work/root"));
$plain = $builder->build($store->read(), null, [], 0);
backupCheck($plain['content'] === $store->read() && $plain['name'] === 'config-freesense.home.arpa-19700101000000.xml', 'Plain backup ' . $plain['name']);
$store->save(str_replace('</freesense>', '<aliases><alias><name>web</name><type>host</type><address>192.0.2.10</address></alias></aliases>'
	. '<installedpackages><package><name>nut</name></package></installedpackages></freesense>', $store->read()));
backupCheck(!str_contains($builder->build($store->read(), null, ['nopackages' => true], 0)['content'], 'installedpackages'), 'Skip packages.');
file_put_contents("$work/root/etc/ssh/ssh_host_ed25519_key", "private-host-key\n");
$withKeys = $builder->build($store->read(), null, ['ssh' => true], 0)['content'];
backupCheck(str_contains($withKeys, '<backupdata>') && !str_contains($withKeys, 'private-host-key'), 'Host keys travel packed.');
$area = $builder->build($store->read(), BackupArea::Aliases, [], 0);
backupCheck(str_starts_with($area['name'], 'aliases-config-') && str_contains($area['content'], 'area="aliases"') && !str_contains($area['content'], '<system>'), 'Area backup.');
backupRefused(static fn() => $builder->build($store->read(), BackupArea::Vlans, [], 0), 'nothing to back up');
$present = array_map(static fn(BackupArea $a): string => $a->value, BackupBuilder::presentAreas($store->document()));
backupCheck(in_array('aliases', $present, true) && !in_array('vlans', $present, true), 'Present areas.');
// The pinned "Limiters" and "Traffic Shaper" areas carry their own section and nothing else.
$shaped = ConfigurationDocument::parse(str_replace('</freesense>', '<shaper><queue><interface>wan</interface></queue></shaper><dnshaper><queue><name>down</name></queue></dnshaper></freesense>', $factory));
foreach ([[BackupArea::TrafficShaper, '<shaper>', '<dnshaper>'], [BackupArea::Limiters, '<dnshaper>', '<shaper>']] as [$choice, $own, $other]) {
	$part = $builder->build((string)$shaped->saveXML(), $choice, [], 0)['content'];
	backupCheck(str_contains($part, $own) && !str_contains($part, $other) && !str_contains($part, '<system>'), $choice->label() . ' area.');
	$merged = (string)ConfigurationRestore::merge(ConfigurationDocument::parse($factory), ConfigurationRestore::read($part)[0], $choice)->saveXML();
	backupCheck(str_contains($merged, $own) && !str_contains($merged, $other) && str_contains($merged, '<system>'), $choice->label() . ' area restore.');
}

// Opening: plain, 2.0 encrypted and the 1.2 format; the passphrase is needed exactly when the file is encrypted.
backupRefused(static fn() => BackupFile::open($plain['content'], 'secret'), 'not encrypted');
$old = "---- BEGIN config.xml ----\n" . chunk_split(base64_encode('cipher'), 64, "\n") . "---- END config.xml ----\n";
backupRefused(static fn() => BackupFile::open($old, ''), 'Enter its password');
$tried = [];
backupCheck(BackupFile::open($old, 'pw', static function (array $argv, string $pass, string $input) use (&$tried): ?string {
	$tried[] = implode(' ', $argv);
	return count($tried) === 2 && $input === 'cipher' ? '<pfsense/>' : null;
}) === '<pfsense/>' && str_contains($tried[0], '-iter 500000') && str_contains($tried[1], '-iter 10000'), 'The pinned key derivations.');
if (is_executable('/usr/bin/openssl')) {
	$sealed = SettingsBundle::seal($plain['content'], 'long-passphrase', 'fw', 'now', '2.0', 100000);
	backupCheck(BackupFile::open($sealed, 'long-passphrase') === $plain['content'], 'Encrypted round trip.');
}

// Restore: refusals change nothing.
$restore = new ConfigurationRestore($store, data: new BackupExtraData("$work/root"), ports: static fn(): array => ['em0', 'em1']);
$before = $store->read();
backupRefused(static fn() => $restore->restore('<pfsense><version>23</version></pfsense>', null), '1.2');
backupRefused(static fn() => $restore->restore($area['content'], null), 'one area only');
backupRefused(static fn() => $restore->restore($area['content'], BackupArea::Nat), 'different area');
backupRefused(static fn() => $restore->restore((string)preg_replace('~<bcrypt-hash>.*?</bcrypt-hash>~', '', $before), null), 'nobody could sign in');
backupRefused(static fn() => $restore->restore(str_replace('<if>em1</if>', '<if>igb9</if>', $before), null), 'does not have');
backupRefused(static fn() => $restore->restore(str_replace('<ipaddr>192.168.1.1</ipaddr>', '<ipaddr>none</ipaddr>', $before), null), 'could not be managed');
backupRefused(static fn() => $restore->restore(str_replace('</freesense>', '<backupdata><file name="../../etc/passwd">eA==</file></backupdata></freesense>', $before), null), 'unknown data file');
backupCheck($store->read() === $before && !ImportedConfiguration::rebuildRequested($store->directory), 'Nothing changed after refusals.');

// An area restore replaces only that area and asks for the firewall to be built at the next start.
$store->save(str_replace('192.0.2.10', '192.0.2.99', str_replace('<hostname>FreeSense</hostname>', '<hostname>changed</hostname>', $before)));
$restore->restore($area['content'], BackupArea::Aliases);
backupCheck(str_contains($store->read(), '192.0.2.10') && str_contains($store->read(), '<hostname>changed</hostname>'), 'Only the aliases came back.');
backupCheck(ImportedConfiguration::rebuildRequested($store->directory), 'The firewall is rebuilt at the next start.');

// A full restore brings the data files back and names packages to install.
file_put_contents("$work/root/etc/ssh/ssh_host_ed25519_key", "other\n");
$warnings = $restore->restore($withKeys, null);
backupCheck(file_get_contents("$work/root/etc/ssh/ssh_host_ed25519_key") === "private-host-key\n" && !str_contains($store->read(), 'backupdata'), 'Keys restored, data removed.');
backupCheck(str_contains(implode(' ', $warnings), 'nut'), 'Packages are named.');

// The commands take a full administrator.
$delegated = static fn(DOMDocument $document) => null;
foreach (BackupForm::cases() as $form) {
	backupRefused(static fn() => $form->execute($store, ['id' => 'cfg-0000000000000000'], $delegated), 'administrator');
}

// Console factory reset: nothing happens without the exact words and a matching password.
$reset = new FactoryReset($store);
backupCheck($reset->ports(['lo0', 'em0', 'em1', 'pflog0']) === ['wan' => 'em0', 'lan' => 'em1'], 'The assigned ports are kept.');
// A router that shows one port (a failed card) is never reset into a single-interface appliance.
backupRefused(static fn() => (new FactoryReset($store))->ports(['em0', 'lo0']), 'two network ports');
backupRefused(static fn() => (new FactoryReset($store))->ports(['lo0']), 'network port');
$ran = [];
$screen = new FactoryResetScreen($reset, static fn(): array => ['em0', 'em1'], static fn(string $p): string => $hash,
	static function () use (&$ran): bool { $ran[] = 'packages'; return true; }, static function () use (&$ran): bool { $ran[] = 'reboot'; return true; });
$before = $store->read();
$say = static fn(string $answer): Closure => static fn(string $prompt): string => $answer;
backupCheck(str_contains($screen->run($say('yes'), $say('x')), 'cancelled'), 'Wrong words.');
backupCheck(str_contains($screen->run($say('FACTORY RESET'), $say('short')), 'Nothing was changed'), 'Weak password.');
backupCheck($store->read() === $before && $ran === [], 'Nothing ran.');
$result = $screen->run($say('FACTORY RESET'), $say('long-enough-password'));
backupCheck(str_contains($result, 'rebooting') && $ran === ['packages', 'reboot'] && !str_contains($store->read(), 'changed')
	&& !str_contains($store->read(), 'installedpackages'), 'Reset: ' . $result);
$note = json_decode((string)@file_get_contents($store->directory . '/config-revision.json'), true);
backupCheck(is_array($note) && preg_match('/\A[A-Za-z0-9._-]+@console\z/', (string)$note['user']) === 1 && $note['description'] === 'Factory reset'
	&& FreeSense\Config\ChangeAttribution::current() === null, 'The factory reset is its own attributed action of the console.');

foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($work, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
	$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
}
rmdir($work);
echo "Backup, restore and factory reset passed.\n";
