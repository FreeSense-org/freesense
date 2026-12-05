<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\FilterLog\FilterLogFrame;
use FreeSense\Firewall\FilterLog\FilterLogHeartbeat;
use FreeSense\Firewall\FilterLog\FilterLogPcap;
use FreeSense\Firewall\FilterLog\FilterLogService;
use FreeSense\Firewall\FilterLog\FilterLogWorker;
use FreeSense\System\PrivateServiceState;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/FakeProcessFacts.php';

function expectLog(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function invalidLog(callable $operation): void {
	try {
		$operation();
	} catch (UnexpectedValueException) {
		return;
	}
	throw new RuntimeException('Malformed capture accepted.');
}
function pflogHeader(int $family, int $action = 0, int $dir = 1): string {
	return pack('C4a16a16N2', 69, $family, $action, 0, 'em1', '', 12, 0xffffffff)
		. str_repeat("\0", 16) . pack('CxxxNxxxx', $dir, 4294967294);
}
function ipv4Log(string $segment, int $proto = 17, int $fragment = 0): string {
	return pack('CCnnnCCn', 0x45, 0, 20 + strlen($segment), 373, $fragment, 64, $proto, 0)
		. inet_pton('192.0.2.20') . inet_pton('198.51.100.21') . $segment;
}
function ipv6Log(string $segment, int $proto): string {
	return pack('NnCC', 0x60000000, strlen($segment), $proto, 64)
		. inet_pton('2001:db8:1::1') . inet_pton('2001:db8:2::2') . $segment;
}
function projectLog(string $frame, ?int $wire = null): array {
	return explode(',', FilterLogFrame::csv($frame, $wire ?? strlen($frame)));
}

$payload = 'SYNTHETIC-PAYLOAD-MUST-NEVER-REACH-LOG';
$udp = pack('n4', 0, 33221, 8 + strlen($payload), 0) . $payload;
$frame = pflogHeader(2) . ipv4Log($udp);
$fields = projectLog($frame);
expectLog(array_slice($fields, 0, 9) === ['12','','','4294967294','em1','match','pass','in','4']
	&& array_slice($fields, 15) === ['17','udp',(string)(28 + strlen($payload)),'192.0.2.20','198.51.100.21','0','33221',(string)strlen($payload)],
	'IPv4 endpoint, action or tracker projection changed.');
expectLog(!str_contains(implode(',', $fields), $payload), 'Packet data persisted.');
$frag = projectLog(pflogHeader(2, 1, 2) . ipv4Log($udp, 17, 1));
expectLog($frag[6] === 'block' && $frag[7] === 'out' && $frag[13] === '8' && array_slice($frag, 20) === ['', ''], 'Fragment exposed false ports.');
expectLog(array_slice(projectLog(substr($frame, 0, 95), strlen($frame)), 20) === ['', ''], 'Truncated datagram exposed ports.');
$long = pack('n4', 7, 8, 256, 0);
expectLog(array_slice(projectLog(pflogHeader(2) . ipv4Log($long)), 20) === ['', ''], 'Impossible UDP length accepted.');
expectLog(array_slice(projectLog(pflogHeader(2) . ipv4Log($long, 17, 0x2000)), 20) === ['7','8','248'],
	'First fragment lost its complete transport header.');
$v6 = projectLog(pflogHeader(28) . ipv6Log(pack('CCxxxxxx', 17, 0) . $udp, 60));
expectLog(array_slice($v6, 12, 2) === ['udp','17'] && array_slice($v6, 15, 4) === ['2001:db8:1::1','2001:db8:2::2','0','33221'],
	'IPv6 extension normalization changed.');
$frag6 = projectLog(pflogHeader(28) . ipv6Log(pack('CCnN', 17, 0, 8, 13) . $udp, 44));
expectLog(array_slice($frag6, 17) === ['', ''], 'Noninitial IPv6 fragment exposed ports.');
$echo = projectLog(pflogHeader(28) . ipv6Log(pack('CCnnn', 128, 0, 0, 23, 4) . $payload, 58));
expectLog(array_slice($echo, 17) === ['request','23','4'], 'IPv6 echo metadata differed.');
$tcp = pack('nnxxNNCCxxxx', 22, 1000, 0, 0, 0, 0);
$tcp[12] = chr(0x50);
$tcp[13] = chr(0x12);
expectLog(array_slice(projectLog(pflogHeader(2) . ipv4Log($tcp . 'private', 6)), 20) === ['22','1000','7','SA'], 'TCP ports, payload length or flag metadata lost.');
$tcp[12] = chr(0xf0);
expectLog(array_slice(projectLog(pflogHeader(2) . ipv4Log($tcp, 6)), 20) === ['', ''], 'Incomplete TCP header exposed ports.');
invalidLog(fn() => projectLog('bad'));
invalidLog(fn() => projectLog(substr_replace($frame, "bad\nname", 4, 8)));
invalidLog(fn() => projectLog($frame, 12));

foreach (['little' => 'V', 'big' => 'N'] as $byteOrder => $word) {
	$header = pack($word, 0xa1b2c3d4) . pack($byteOrder === 'little' ? 'v2' : 'n2', 2, 4)
		. pack($word . '4', 0, 0, 384, 117);
	$record = pack($word . '4', 42, 123456, strlen($frame), strlen($frame)) . $frame;
	$reader = new FilterLogPcap();
	$events = [];
	foreach (str_split($header . $record . $record, 3) as $slice) {
		$reader->push($slice, static function (string $event, int $size) use (&$events): void {
			$events[] = FilterLogFrame::csv($event, $size);
		});
	}
	$reader->finish();
	expectLog($reader->ready() && count($events) === 2 && $events[0] === implode(',', $fields), 'Partial PCAP frame boundaries failed.');
	invalidLog(fn() => (new FilterLogPcap())->push(substr($header, 0, 20) . pack($word, 1), static fn() => null));
	invalidLog(fn() => $reader->push(pack($word . '4', 1, 0, 385, 385), static fn() => null));
	$partial = new FilterLogPcap();
	$partial->push($header . substr($record, 0, -1), static fn() => null);
	invalidLog($partial->finish(...));
}

$emitted = [];
$worker = new FilterLogWorker(static function (string $csv) use (&$emitted): bool {
	$emitted[] = $csv;
	return true;
});
$worker->consume('short', 5, 1000000000);
for ($i = 0; $i < 2000; ++$i) {
	$worker->consume($frame, strlen($frame), 1000000000);
}
for ($i = 0; $i < 20; ++$i) {
	$worker->consume($frame, strlen($frame), 2000000000);
}
expectLog($worker->counts() === ['accepted' => 79, 'malformed' => 1, 'rate_limited' => 1941] && count($emitted) === 79,
	'Rate limiting or explicit event accounting failed.');

$directory = realpath(sys_get_temp_dir()) . '/fs-filterlog-test-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
$file = $directory . '/heartbeat';
try {
	[$reader, $writer] = FilterLogService::channel(new PrivateServiceState($directory));
	expectLog(!file_exists($directory . '/capture.fifo'), 'Raw packet channel remained addressable.');
	// The decoder must see the capture-side EOF without an incoming packet or an external signal.
	$child = proc_open([PHP_BINARY, '-r', 'stream_set_timeout(STDIN, 2); echo feof(STDIN) || (fread(STDIN, 1) === "" && feof(STDIN)) ? "closed" : "open";'],
		[0 => $reader, 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
	fclose($reader);
	fclose($writer);
	$read = [$pipes[1]];
	$write = $except = null;
	$exited = stream_select($read, $write, $except, 2) === 1 && stream_get_contents($pipes[1]) === 'closed';
	if (!$exited) {
		proc_terminate($child);
	}
	fclose($pipes[1]);
	proc_close($child);
	expectLog($exited, 'Idle decoder kept the capture writer alive after exec.');
	expectLog(FilterLogHeartbeat::read($directory)['state'] === 'stopped', 'Absent collector showed as live.');
	$beat = fopen($file, 'x+b');
	chmod($file, 0600);
	FilterLogHeartbeat::write($beat, true, $worker->counts());
	$status = FilterLogHeartbeat::read($directory, getmypid());
	expectLog($status === ['state' => 'running'] + $worker->counts(), 'Running counters failed.');
	expectLog(FilterLogHeartbeat::read($directory, getmypid() + 1)['state'] === 'unavailable', 'Different decoder heartbeat accepted.');
	flock($beat, LOCK_EX);
	expectLog(FilterLogHeartbeat::read($directory)['state'] === 'unavailable', 'Reader waited on a writer.');
	flock($beat, LOCK_UN);
	$facts = new FakeProcessFacts();
	$service = new FilterLogService($facts, directory: $directory);
	$quietService = new FilterLogService($facts, ignoreIpOptions: true, directory: $directory);
	$binary = realpath(PHP_BINARY);
	$facts->process(getmypid(), basename($binary), ['path' => $binary, 'args' => [$binary, '/usr/local/libexec/freesense-filterlog-decode', '--ignore-ip-options'], 'user' => '_pflogd']);
	$facts->process(17, 'tcpdump', ['path' => '/usr/sbin/tcpdump', 'args' => ['/usr/sbin/tcpdump', '-n', '-p', '-U', '--immediate-mode', '-s', '384', '-i', 'pflog0', '-Z', '_pflogd', '-w', '-']]);
	foreach (['decoder' => getmypid(), 'capture' => 17] as $child => $pid) {
		$record = "$directory/$child/child.pid";
		file_put_contents($record, (string)$pid);
		$facts->pidfiles[$record] = ['pid' => $pid, 'locked' => true, 'uid' => 0];
	}
	expectLog($service->running() && !$service->running(configuredOnly: true) && $quietService->running(configuredOnly: true),
		'The service must recognise the owned decoder across a settings change and restart it for the new mode.');
	foreach (['decoder', 'capture'] as $child) {
		unlink("$directory/$child/child.pid");
		rmdir("$directory/$child");
	}
	FilterLogHeartbeat::write($beat, false, $worker->counts());
	expectLog(FilterLogHeartbeat::read($directory)['state'] === 'unavailable', 'Closed capture still live.');
	fclose($beat);
	unlink($file);
	symlink('/dev/null', $file);
	expectLog(FilterLogHeartbeat::read($directory)['state'] === 'unavailable', 'Unsafe heartbeat accepted.');
} finally {
	if (is_link($file) || is_file($file)) {
		unlink($file);
	}
	rmdir($directory);
}
echo "Filter log PFLOG metadata, stream framing, bounded rate and health checks passed.\n";
