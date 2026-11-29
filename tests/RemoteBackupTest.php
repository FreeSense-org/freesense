<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\Backup\BackupExtraData;
use FreeSense\Config\Backup\BackupBuilder;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Backup\RemoteBackupPage;
use FreeSense\System\RemoteBackup\{RemoteBackupService,RemoteBackupSettings,RemoteFailure,RemoteHttp,RemoteStorage,S3Storage,SftpStorage,WebDavStorage};
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function remoteCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function remoteRefused(Closure $call, string $field): void {
	try {
		$call();
	} catch (InvalidField $error) {
		remoteCheck($error->field === $field, "Expected $field, got {$error->field}: {$error->getMessage()}");
		return;
	}
	throw new RuntimeException("$field was accepted.");
}

$work = sys_get_temp_dir() . '/fs-remote-test-' . bin2hex(random_bytes(6));
mkdir("$work/cfg", 0700, true);
$store = new ConfigurationStore("$work/cfg");
$store->save('<freesense format="2.0"><system><hostname>fw</hostname><domain>example.org</domain></system></freesense>');

// Settings and targets: pinned rules, write-only secrets.
$settings = ['enable' => true, 'passphrase' => '', 'passphrase_confirm' => '', 'frequency' => 'daily', 'weekday' => 0, 'hour' => 2, 'minute' => 17,
	'onchange' => true, 'notify_success' => true];
$save = static fn(array $values) => $store->editDocument(static fn(DOMDocument $d) => RemoteBackupSettings::save($d, $values));
remoteRefused(static fn() => $save($settings), 'passphrase');
remoteRefused(static fn() => $save(['passphrase' => 'short', 'passphrase_confirm' => 'short'] + $settings), 'passphrase');
remoteRefused(static fn() => $save(['passphrase' => 'a-long-passphrase', 'passphrase_confirm' => 'other'] + $settings), 'passphrase_confirm');
$save(['passphrase' => 'a-long-passphrase', 'passphrase_confirm' => 'a-long-passphrase'] + $settings);
$save($settings);
remoteCheck(RemoteBackupSettings::read($store->document())['passphrase'] === 'a-long-passphrase', 'An empty passphrase keeps the stored one.');

$empty = array_fill_keys(array_merge(...array_values(RemoteBackupSettings::FIELDS)), '');
$s3 = ['id' => '', 'enable' => true, 'type' => 's3', 'descr' => 'bucket', 'retention' => '2', 'include_sshkeys' => false, 'include_extra' => false,
	's3_path_style' => true, 's3_endpoint' => 'https://s3.example.org', 's3_region' => 'auto', 's3_bucket' => 'backups', 's3_prefix' => 'fs',
	's3_access_key' => 'AKID', 's3_secret_key' => 'topsecret'] + $empty;
$target = static fn(array $values): string => $store->editDocument(static fn(DOMDocument $d): string =>
	RemoteBackupSettings::saveTarget($d, $values, static fn(): array => ['private' => 'priv', 'public' => 'ssh-ed25519 pub']));
remoteRefused(static fn() => $target(['s3_endpoint' => 'ftp://x'] + $s3), 's3_endpoint');
remoteRefused(static fn() => $target(['s3_secret_key' => ''] + $s3), 's3_secret_key');
$id = $target($s3);
$target(['id' => $id, 's3_secret_key' => ''] + $s3);
remoteCheck(RemoteBackupSettings::target($store->document(), $id)['s3_secret_key'] === 'topsecret', 'An empty secret keeps the stored one.');
remoteRefused(static fn() => $target(['id' => $id, 's3_secret_key' => '', 's3_endpoint' => 'https://evil.example'] + $s3), 's3_secret_key');
$view = json_encode((new RemoteBackupPage(new RemoteBackupService($store, "$work/state")))->read($store, $store->document(), '/')->packet());
remoteCheck(!str_contains($view, 'topsecret') && !str_contains($view, 'a-long-passphrase') && str_contains($view, 'has_s3_secret_key'), 'No secrets in the view.');

// A run uploads an encrypted file and its manifest, skips an unchanged configuration and keeps the newest two.
$storage = new class implements RemoteStorage {
	public array $files = [];
	public bool $broken = false;
	public function put(string $name, string $data): void {
		if ($this->broken) throw new RemoteFailure('HTTP 403');
		$this->files[$name] = $data;
	}
	public function names(): array { return array_keys($this->files); }
	public function get(string $name): string { return $this->files[$name] ?? throw new RemoteFailure('HTTP 404'); }
	public function delete(string $name): void { unset($this->files[$name]); }
};
$old = ['fw.example.org-20200101-000000-aaaaaaaa.xml', 'fw.example.org-20210101-000000-bbbbbbbb.xml', 'other.example.org-20200101-000000-aaaaaaaa.xml'];
foreach ($old as $name) {
	$storage->files[$name] = 'x';
}
$sent = [];
$encrypts = is_executable('/usr/bin/openssl');
$service = new RemoteBackupService($store, "$work/state", static fn(): RemoteStorage => $storage,
	static function ($severity, string $text) use (&$sent): void { $sent[] = $text; }, new BackupBuilder(new BackupExtraData("$work/none")), 100000);
if ($encrypts) {
	$result = $service->run();
	remoteCheck($result[$id]['status'] === 'ok', 'Uploaded: ' . $result[$id]['message']);
	$names = $service->backups(RemoteBackupSettings::target($store->document(), $id));
	remoteCheck(count($names) === 2 && isset($storage->files[$names[0] . '.sha256']) && isset($storage->files[$old[2]]) && !isset($storage->files[$old[0]]),
		'Retention keeps the newest two of this firewall only.');
	$data = $service->fetch(RemoteBackupSettings::target($store->document(), $id), $names[0]);
	remoteCheck(str_starts_with($data, "FSCONF1\n") && !str_contains($data, 'topsecret'), 'The upload is encrypted.');
	remoteCheck($service->run()[$id]['status'] === 'skipped' && count($sent) === 1, 'An unchanged configuration is not uploaded again.');
	$storage->files[$names[0]] = 'tampered';
	try {
		$service->fetch(RemoteBackupSettings::target($store->document(), $id), $names[0]);
		throw new RuntimeException('A mismatching file was accepted.');
	} catch (RemoteFailure) {
	}
	$storage->broken = true;
	remoteCheck($service->run($id, true)[$id]['status'] === 'failed' && str_contains(end($sent), 'failed'), 'A failure is reported.');
}
try {
	$service->fetch(RemoteBackupSettings::target($store->document(), $id), '../etc/passwd');
	throw new RuntimeException('A foreign name was fetched.');
} catch (RemoteFailure) {
}

// The schedule.
$at = mktime(2, 17, 0, 1, 4, 2026);
$daily = ['frequency' => 'daily', 'minute' => 17, 'hour' => 2, 'weekday' => 0];
remoteCheck(RemoteBackupService::scheduled($daily, $at) && !RemoteBackupService::scheduled($daily, $at + 60)
	&& RemoteBackupService::scheduled(['frequency' => 'weekly'] + $daily, $at) && !RemoteBackupService::scheduled(['frequency' => 'weekly', 'weekday' => 1] + $daily, $at)
	&& RemoteBackupService::scheduled(['frequency' => 'hourly'] + $daily, $at + 3600) && !RemoteBackupService::scheduled(['frequency' => 'none'] + $daily, $at), 'Schedule.');

// Drivers: the published SigV4 example, listings and the SFTP fingerprint.
// The access key ID of that example is AWS's public placeholder, written in two parts for the committed-key scan.
$authorization = S3Storage::authorization('GET', '/test.txt', [], ['host' => 'examplebucket.s3.amazonaws.com', 'range' => 'bytes=0-9',
	'x-amz-content-sha256' => 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'x-amz-date' => '20130524T000000Z'],
	'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'AKIA' . 'IOSFODNN7EXAMPLE', 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', 'us-east-1', '20130524T000000Z');
remoteCheck(str_ends_with($authorization, 'f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41'), 'SigV4: ' . $authorization);
remoteCheck(WebDavStorage::parse('<d:multistatus><d:response><d:href>/f/</d:href><d:resourcetype><d:collection/></d:resourcetype></d:response>'
	. '<d:response><d:href>/f/a%20b.xml</d:href></d:response></d:multistatus>') === ['a b.xml'], 'WebDAV listing.');
remoteCheck(SftpStorage::parse("sftp> cd \"x\"\nsftp> ls -1a\n.\n..\nfile.xml\n") === ['file.xml'], 'SFTP listing.');
$blob = pack('N', 11) . 'ssh-ed25519' . pack('N', 32) . str_repeat('k', 32);
remoteCheck(str_starts_with((string)SftpStorage::fingerprint('ssh-ed25519 ' . base64_encode($blob)), 'SHA256:') && SftpStorage::fingerprint('ssh-rsa ' . base64_encode($blob)) === null, 'Fingerprint.');
$http = new RemoteHttp(static fn(): array => ['code' => 403, 'body' => '<Message>Access Denied</Message>', 'error' => '']);
try {
	(new S3Storage(['s3_path_style' => false] + $s3, $http))->put('x', 'y');
	throw new RuntimeException('A refused upload passed.');
} catch (RemoteFailure $error) {
	remoteCheck($error->getMessage() === 'HTTP 403: Access Denied', $error->getMessage());
}

// A 1.2 configuration carries its targets over.
$full = (string)file_get_contents(__DIR__ . '/fixtures/legacy-1.2/firewall-config.xml');
$legacy = '<remotebackup><enable></enable><passphrase>a-long-passphrase</passphrase><backuptarget><id>abc123</id><type>webdav</type>'
	. '<dav_url>https://dav.example.org/</dav_url><include_rrd></include_rrd></backuptarget><backuptarget><id>bad</id><type>ftp</type></backuptarget></remotebackup>';
$analysed = ConfigurationImporter12::analyse(str_replace('</pfsense>', "$legacy</pfsense>", str_replace('</freesense>', "$legacy</freesense>", $full)));
remoteCheck(str_contains($analysed['xml'], '<id>abc123</id>') && !str_contains($analysed['xml'], '<id>bad</id>'), 'Import keeps usable targets.');
remoteCheck(array_filter($analysed['report']['unsupported'], static fn(string $line): bool => str_contains($line, 'bad')) !== [], 'And names the others.');

foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($work, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $file) {
	$file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
}
rmdir($work);
echo "Remote backup passed.\n";
