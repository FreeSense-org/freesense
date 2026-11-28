<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Http\ManagementReadChannel;
use FreeSense\Http\ManagementReadService;
use FreeSense\Http\ManagementResponse;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
function checkChannel(bool $ok, string $reason): void {
	if (!$ok) {
		throw new RuntimeException($reason);
	}
}
if (($argv[1] ?? '') === '--serve') {
	(new ManagementReadService($argv[2], 'daemon', $argv[3]))->run(
		static fn(): ManagementResponse => throw new RuntimeException('Unexpected HTTP read'),
		static function (array $packet): array {
			if ($packet !== ['op' => 'release', 'handle' => str_repeat('x', 43)]) {
				throw new InvalidArgumentException('Unknown stream operation');
			}
			return ['released' => true];
		});
}
if (trim(CommandOutput::read(['/usr/bin/id','-u'])->stdout) !== '0') {
	echo "Root-owned socket metadata checks require a root-run test or isolated guest.\n";
	exit(0);
}
$liveWorker = PHP_OS === 'FreeBSD' ? 'www' : 'www-data';
$dir = sys_get_temp_dir() . '/fs-live-channels-' . bin2hex(random_bytes(8));
mkdir($dir, 0755);
chmod($dir, 0755);
$service = proc_open([PHP_BINARY, __FILE__, '--serve', $dir, $liveWorker], [
	0 => ['file','/dev/null','r'], 1 => ['file','/dev/null','w'], 2 => ['file','/dev/null','w']], $pipes);
try {
	for ($i=0; $i<100 && !file_exists("$dir/live-control.sock"); ++$i) {
		clearstatcache();
		usleep(20000);
	}
	$readKey = "$dir/peer.key";
	$liveKey = "$dir/live-peer.key";
	foreach ([['daemon',$readKey,"$dir/read.sock"],[$liveWorker,$liveKey,"$dir/live-control.sock"]] as [$worker,$key,$sock]) {
		checkChannel(fileowner($key) === (int)CommandOutput::read(['/usr/bin/id','-u',$worker])->stdout && (fileperms($key)&0777) === 0400
			&& filegroup($sock) === (int)CommandOutput::read(['/usr/bin/id','-g',$worker])->stdout && fileowner($sock) === 0
			&& (fileperms($sock)&0777) === 0660, 'Channel ownership or access modes differ');
	}
	checkChannel(fileowner($readKey) !== fileowner($liveKey) && !hash_equals(file_get_contents($readKey),file_get_contents($liveKey)), 'Shared worker credential');
	$channel = new ManagementReadChannel($dir);
	$release = ['op'=>'release','handle'=>str_repeat('x',43)];
	checkChannel($channel->control($release) === ['released'=>true], 'Live proof could not reach its control operation');
	checkChannel($channel->request($release)->packet()['status'] === 403, 'Live operation reached HTTP channel');
	try {
		$channel->control(['REQUEST_METHOD'=>'POST','REQUEST_URI'=>'/api/v1/status/live-ticket']);
		throw new LogicException('Stream worker invoked HTTP operation');
	} catch (RuntimeException $e) {
		checkChannel($e::class === RuntimeException::class, 'Unexpected live error');
	}
	$stream = stream_socket_client("unix://$dir/live-control.sock", timeout: 1);
	stream_set_timeout($stream, 2);
	$nonce = fread($stream, 32);
	$body = json_encode($release, JSON_THROW_ON_ERROR);
	$wrong = hash_hmac('sha256', $nonce . $body, file_get_contents($readKey), true) . $body;
	fwrite($stream, pack('N',strlen($wrong)) . $wrong);
	checkChannel(stream_get_contents($stream) === '' && feof($stream), 'HTTP worker proof authorized the live channel');
	fclose($stream);
	checkChannel($channel->control($release) === ['released'=>true], 'Malformed peer interrupted other accepted reads');
} finally {
	proc_terminate($service);
	proc_close($service);
	foreach (glob("$dir/*") as $file) {
		unlink($file);
	}
	rmdir($dir);
}
echo "Separate CGI and stream socket ownership, operation limits and nonce proofs passed.\n";
