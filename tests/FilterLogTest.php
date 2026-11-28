<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\FilterLog\FilterLog;
use FreeSense\Firewall\FilterLog\FilterLogFilter;
use FreeSense\Firewall\FilterLog\FilterLogRecord;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
function logExpect(bool $ok, string $reason): void {
	if (!$ok) throw new RuntimeException($reason);
}
function logReject(callable $action): void {
	try { $action(); } catch (InvalidArgumentException | RuntimeException) { return; }
	throw new RuntimeException('Accepted an invalid filter or unsafe firewall log.');
}
$one = 'Nov 21 08:10:05 firewall filterlog[123]: 1,,,0,em0,match,pass,in,4,0x00,,64,123,0,none,17,udp,28,192.0.2.2,192.0.2.1,43100,33221,0';
$two = '<134>1 2026-11-21T08:10:06.123Z firewall filterlog 124 - - 4,,,23,em1,match,block,out,6,0x00,0x00000,64,ipv6-icmp,58,8,2001:db8::2,2001:db8::1,request,22,1';
$three = str_replace(['17,udp,28','43100,33221,0'], ['6,tcp,40','443,61000,0,S'], $one);
$dir = sys_get_temp_dir() . '/fs12-current-log-' . bin2hex(random_bytes(7));
mkdir($dir, 0700);
$path = "$dir/filter.log";
$clock = static fn(): array => ['state'=>'stopped','accepted'=>2,'malformed'=>0,'rate_limited'=>0];
$reader = new FilterLog($path, $clock);
$read = static fn(array $fields = []): array => $reader->read(FilterLogFilter::fromInput($fields, ['lan'=>'em0','wan'=>'em1']));
try {
	file_put_contents($path, ''); chmod($path, 0600);
	logExpect($read()['rows'] === [] && !$read()['partial'], 'Empty log.');
	$private = 'synthetic-payload-must-remain-private';
	file_put_contents($path, "$one\n$two\n$three,$private\nnot a native record\n$one");
	$result = $read();
	logExpect(array_column($result['rows'], 'protocol') === ['tcp','icmpv6','udp'] && $result['scanned'] === 4
		&& $result['malformed'] === 1 && $result['partial'] && !$result['truncated'] && $result['collector']['state'] === 'stopped', 'Mixed private log.');
	logExpect($result['rows'][0]['source'] === '192.0.2.2:443' && $result['rows'][1]['source'] === '2001:db8::2'
		&& $result['rows'][1]['time'] === '2026-11-21T08:10:06.123Z' && $result['rows'][1]['rule'] === 4
		&& !str_contains(json_encode($result, JSON_THROW_ON_ERROR), $private), 'Protocol metadata or payload exposure.');
	logExpect($read(['action'=>'block','interface'=>'wan','filter'=>'IPV6','protocol'=>'icmpv6'])['shown'] === 1, 'Compound filters.');
	logExpect($read(['filter'=>'host-with-no-events'])['shown'] === 0 && $read(['limit'=>'1'])['reasons'] === ['rows'], 'Empty and limited matches.');
	foreach ([['interface'=>'lo0'],['action'=>'trap'],['protocol'=>'shell'],['filter'=>str_repeat('x',101)],['filter'=>"a\tb"],
		['limit'=>0],['limit'=>'01'],['limit'=>501],['other'=>'x'],['limit'=>null]] as $bad) logReject(fn() => $read($bad));
	logExpect($read(['source'=>'192.0.2.0/24','destination'=>'192.0.2.1','destinationPort'=>'33221','direction'=>'in'])['shown'] === 1,
		'Address, port and direction filters should intersect.');
	logExpect($read(['source'=>'2001:0db8::2/128','destination'=>'2001:db8::/64','tracker'=>'23','time'=>'08:10:06'])['shown'] === 1,
		'Canonical IPv6 address, tracker and time filters should match.');
	logExpect($read(['tcpFlags'=>'s'])['shown'] === 1 && $read(['tcpFlags'=>'SA'])['shown'] === 0,
		'TCP flags must match present transport metadata.');
	logExpect($read(['source'=>'::/0','sourcePort'=>'0'])['shown'] === 0 && $read(['tracker'=>'0'])['shown'] === 2
		&& $read(['source'=>'192.0.2.20'])['shown'] === 0, 'Missing ports and exact host values must be distinct.');
	foreach ([['source'=>'192.0.2.1/24'],['destination'=>'host.test'],['destinationPort'=>'65536'],
		['sourcePort'=>'1e3'],['tracker'=>'4294967296'],['direction'=>'inbound']] as $bad) logReject(fn() => $read($bad));
	$fragment = substr($one, 0, strpos($one, ',43100'));
	logExpect(FilterLogRecord::parse($fragment)['source'] === '192.0.2.2', 'Invented ports for an incomplete transport.');
	foreach ([str_replace('Nov 21','Feb 31',$one),str_replace('2026-11-21','2026-11-32',$two),str_replace('em0',"em0\x1b",$one),
		str_replace('33221','70000',$one),str_replace('192.0.2.2','2001:db8::3',$one),str_replace('filterlog','other',$one)] as $bad) {
		logExpect(FilterLogRecord::parse($bad) === null, 'Malformed row was retained.');
	}
	rename($path, "$path.old"); file_put_contents($path, "$two\n"); chmod($path, 0600);
	logExpect($read()['shown'] === 1 && $read()['rows'][0]['protocol'] === 'icmpv6', 'Rotation must reopen the new inode.');
	file_put_contents($path, ''); logExpect($read()['shown'] === 0, 'Truncation should reset the readable range.');
	chmod($path, 0644); logReject(fn() => $read()); chmod($path, 0600);
	unlink($path); symlink("$path.old", $path); logReject(fn() => $read()); unlink($path); logReject(fn() => $read());
	file_put_contents($path, str_repeat("bad\n", 5001)); chmod($path, 0600);
	logExpect($read()['scanned'] === 5000 && $read()['reasons'] === ['records'], 'Scan window length.');
	$file = fopen($path,'wb'); fwrite($file, str_repeat('x', 1048580) . "\n$one\n"); fclose($file);
	memory_reset_peak_usage(); $memory = memory_get_usage(); $start = hrtime(true);
	$bounded = $read(); $micros = intdiv(hrtime(true) - $start, 1000); $peak = memory_get_peak_usage() - $memory;
	logExpect($bounded['scanned'] === 1 && $bounded['shown'] === 1 && $bounded['reasons'] === ['bytes'] && $micros < 2000000
		&& $peak < 5000000 && strlen(json_encode($bounded, JSON_THROW_ON_ERROR)) <= 524288, 'Tail byte, memory, elapsed or response bound.');
	echo "Bounded private log: $micros µs, $peak peak additional bytes; records, metadata, grants boundary inputs, rotation and filtering passed.\n";
} finally {
	foreach (glob("$dir/*") as $file) unlink($file);
	rmdir($dir);
}
