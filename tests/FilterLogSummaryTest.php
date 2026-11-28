<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Firewall\FilterLog\{FilterLog, FilterLogFile, FilterLogSummary};

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function expectSummary(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}
function deniedSummary(FilterLog $log): void {
	try { $log->summary(); } catch (RuntimeException) { return; }
	throw new LogicException('An unsafe private log was opened.');
}
function packetLog(string $address, string $device, string $action, string $protocol, ?int $sourcePort, ?int $destPort): string {
	$number = ['tcp'=>6, 'udp'=>17, 'sctp'=>132, 'gre'=>47, 'icmp'=>1, 'icmpv6'=>58][$protocol];
	$header = 'Nov 21 08:10:05 firewall filterlog[123]: 1,,,0,' . "$device,match,$action,in,";
	if (str_contains($address, ':')) {
		$body = "6,0x00,0x00000,64,$protocol,$number,48,$address,2001:db8::90";
	} else {
		$body = "4,0x00,,64,123,0,none,$number,$protocol,48,$address,192.0.2.90";
	}
	return $header . $body . ($sourcePort === null ? '' : ",$sourcePort,$destPort,0") . "\n";
}
function labelCounts(array $facet): array { return array_column($facet['items'], 'count', 'label'); }
function archiveLog(string $path, string $bytes): void {
	$source = tmpfile();
	fwrite($source,$bytes);
	rewind($source);
	$p = proc_open(['/usr/bin/bzip2','-c'],[0=>$source,1=>['file',$path,'wb'],2=>['file','/dev/null','w']],$pipes);
	expectSummary(proc_close($p)===0,'Could not prepare private bzip2 fixture.');
	fclose($source);
	chmod($path,0600);
}
$dir = sys_get_temp_dir() . '/fssummary-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
$path = "$dir/filter.log";
$reader = new FilterLog($path, static fn() => throw new LogicException('Summary consulted independent collector status.'));
$summary = static fn() => $reader->summary(['em0'=>'LAN','em1'=>'WAN']);
$first = packetLog('192.0.2.1','em0','pass','tcp',0,443);
try {
	file_put_contents($path, ''); chmod($path, 0600);
	$empty = $summary();
	expectSummary($empty['totals'] === ['entries'=>0,'block'=>0,'pass'=>0,'sources'=>0]
		&& array_keys($empty['facets']) === ['action','interface','protocol','source','destination','sourcePort','destinationPort']
		&& !array_filter($empty['facets'], static fn($f) => $f !== ['items'=>[],'other'=>0,'distinct'=>0]), 'Empty summary shape.');
	$body = $first . packetLog('192.0.2.2','em0','block','tcp',0,53) . packetLog('192.0.2.3','em1','pass','udp',53,53)
		. packetLog('2001:db8::1','em1','block','udp',53,53) . packetLog('2001:0db8::1','retired0','reject','icmpv6',null,null)
		. packetLog('192.0.2.5','em1','pass','gre',null,null) . packetLog('192.0.2.6','em0','block','sctp',65535,443)
		. packetLog('192.0.2.7','em0','pass','tcp',null,null);
	file_put_contents($path, $body . "invalid private raw fragment\n" . rtrim($first,"\n"));
	$result = $summary(); $facets = $result['facets'];
	expectSummary($result['totals'] === ['entries'=>8,'block'=>4,'pass'=>4,'sources'=>7] && labelCounts($facets['action']) === ['pass'=>4,'block'=>4],
		'Counters and newest-first ties.');
	expectSummary(labelCounts($facets['interface']) === ['LAN'=>4,'WAN'=>3,'retired0'=>1] && labelCounts($facets['protocol'])['UDP']===2,
		'Interface labels and dual-stack normalization.');
	expectSummary(labelCounts($facets['source']) === ['2001:db8::1'=>2,'192.0.2.7'=>1,'192.0.2.6'=>1,'192.0.2.5'=>1,'192.0.2.3'=>1]
		&& $facets['source']['distinct']===7 && $facets['source']['other']===2, 'Top five source counts or ties changed.');
	expectSummary(labelCounts($facets['destination']) === ['192.0.2.90'=>6,'2001:db8::90'=>2], 'IPv6 destinations include an endpoint port.');
	expectSummary(labelCounts($facets['sourcePort']) === ['UDP/53'=>2,0=>2,'SCTP/65535'=>1]
		&& $facets['sourcePort']['other']===3 && $facets['sourcePort']['distinct']===4, 'Missing port, zero port or SCTP classification changed.');
	$ports = array_column($facets['destinationPort']['items'],null,'label');
	expectSummary(isset($ports['UDP/53'],$ports['TCP/53'],$ports['TCP/443'],$ports['SCTP/443']) && ($ports['TCP/443']['service'] ?? false)===getservbyport(443,'tcp')
		&& ($ports['UDP/53']['service'] ?? false)===getservbyport(53,'udp') && $facets['destinationPort']['other']===3, 'Service names or protocol/port buckets changed.');
	foreach ($facets as $facet) expectSummary(array_sum(array_column($facet['items'],'count')) + $facet['other'] === 8, 'Facet shares must cover all entries.');
	$coverage = $result['coverage'];
	expectSummary($coverage['limit']===10000 && $coverage['scanned']===9 && $coverage['malformed']===1 && $coverage['partial'] && !$coverage['truncated']
		&& $coverage['scope']==='current-and-rotated' && $coverage['archives']===0 && !str_contains(json_encode($result),'private raw'),
			'Snapshot coverage or private data handling changed.');
	$bulk='';
	for ($n=0;$n<10000;++$n) $bulk .= packetLog('10.0.'.intdiv($n,256).'.'.($n%256),'em0','pass','udp',$n,$n);
	file_put_contents($path, packetLog('203.0.113.9','em1','block','tcp',443,443).$bulk);
	unset($bulk);
	$started=hrtime(true); memory_reset_peak_usage(); $usage=memory_get_usage();
	$recent=$summary(); $us=intdiv(hrtime(true)-$started,1000); $peak=memory_get_peak_usage()-$usage;
	expectSummary($recent['totals']===['entries'=>10000,'block'=>0,'pass'=>10000,'sources'=>10000] && $recent['coverage']['reasons']===['records']
		&& $recent['facets']['sourcePort']['other']===9995 && strlen(json_encode($recent,JSON_THROW_ON_ERROR))<8192, 'Summary truncated to display limit or retained the wrong 10,000.');
	file_put_contents($path,str_repeat('x',FilterLogSummary::MAX_BYTES+1)."\n".$first);
	expectSummary($summary()['coverage']['reasons']===['bytes'] && $summary()['totals']['entries']===1,'Suffix budget or split leading line.');
	rename($path,"$path.previous"); file_put_contents($path,$first); chmod($path,0600);
	expectSummary($summary()['totals']['entries']===1, 'Summary failed to reopen current inode after rotation.');
	chmod($path,0644); deniedSummary($reader); chmod($path,0600);
	link($path,"$path.link"); deniedSummary($reader); unlink("$path.link"); unlink($path);
	symlink("$path.previous", $path); deniedSummary($reader); unlink($path); deniedSummary($reader);

	file_put_contents($path, $first . 'unfinished'); chmod($path,0600);
	$v6 = packetLog('2001:db8::7','em3','block','udp',32770,53);
	archiveLog("$path.0.bz2", str_replace('08:10:05','01:00:00',$v6)."malformed\n");
	archiveLog("$path.1.bz2", str_repeat(str_replace('08:10:05','00:00:00',$v6),2));
	archiveLog("$path.6.bz2", str_replace('Nov 21','Nov 20',$first));
	symlink("$path","$path.7.bz2");
	file_put_contents("$path.2.zip","ignored");
	$history=$summary(); $c=$history['coverage'];
	expectSummary($history['totals']===['entries'=>5,'block'=>3,'pass'=>2,'sources'=>2] && $c['archives']===3 && $c['scanned']===6 && $c['malformed']===1
		&& $c['partial'] && !$c['truncated'] && $c['oldest']==='Nov 20 08:10:05' && $c['newest']==='Nov 21 08:10:05', 'Current, sparse numbered archives, missing data or dates.');
	$normal = (new FilterLog($path,static fn()=>[]))->read(\FreeSense\Firewall\FilterLog\FilterLogFilter::fromInput([]));
	expectSummary($normal['shown']===1 && $normal['scanned']===1,'Normal rows disclosed archived data.');
	foreach ([0,1,6] as $slot) unlink("$path.$slot.bz2");
	archiveLog("$path.0.bz2", str_repeat($v6,9999));
	archiveLog("$path.1.bz2", $first);
	$limited = $summary();
	expectSummary($limited['totals']===['entries'=>10000,'block'=>9999,'pass'=>1,'sources'=>2] && $limited['coverage']['archives']===1 &&
		$limited['coverage']['reasons']===['records'],'Newest combined window wrongly included an older generation.');
	archiveLog("$path.0.bz2",str_repeat('x', FilterLogSummary::MAX_BYTES+1));
	$bounded=$summary();
	expectSummary($bounded['totals']['entries']===1 && $bounded['coverage']['reasons']===['bytes'] && !$bounded['coverage']['archives'],
		'Expansion limit skipped ahead to an older archive.');
	$expired=FilterLogFile::open("$path.0.bz2")->expand(4096, hrtime(true)-1);
	expectSummary($expired===['','time'],'Expired archive budget started a decoder.');
	file_put_contents("$path.0.bz2",'invalid'); deniedSummary($reader);
	archiveLog("$path.0.bz2", $first); $contents=file_get_contents("$path.0.bz2");
	file_put_contents("$path.0.bz2",substr($contents,0,-4)); deniedSummary($reader);
	file_put_contents("$path.0.bz2",$contents.'surplus'); deniedSummary($reader);
	file_put_contents("$path.0.bz2",$contents); chmod("$path.0.bz2",0644); deniedSummary($reader); chmod("$path.0.bz2",0600);
	link("$path.0.bz2","$path.hard"); deniedSummary($reader); unlink("$path.hard");
	$held=FilterLogFile::open("$path.0.bz2"); rename("$path.0.bz2","$path.moved"); archiveLog("$path.0.bz2",$first);
	try { $held->verify(false); throw new LogicException('Replaced archive inode was trusted.'); } catch (RuntimeException) {}
	unlink("$path.0.bz2"); symlink("$path.moved","$path.0.bz2"); deniedSummary($reader); unlink("$path.0.bz2");
	file_put_contents("$path.0",$first); chmod("$path.0",0600);
	expectSummary($summary()['coverage']['archives']===2 && $summary()['totals']['entries']===3, 'A stable uncompressed newsyslog generation was lost.');
	archiveLog("$path.0.bz2",$first); deniedSummary($reader); unlink("$path.0.bz2");
	chmod("$path.0",0644); deniedSummary($reader); unlink("$path.0");
	$active=FilterLogFile::open($path); touch($path,time()-60);
	try { $active->verify(true); throw new LogicException('Same-size current rewrite was treated as an append.'); } catch (RuntimeException) {}
	$active=FilterLogFile::open($path); file_put_contents($path,"\n",FILE_APPEND); $active->verify(true);
	echo "Verified seven owned newsyslog names, checksum and identity refusal, combined line/byte/time budgets and current-only normal rows.\n";
	echo "Seven-facet private firewall summary passed including 10,000 distinct sources and port pairs in $us Âµs, $peak additional peak bytes.\n";
} finally {
	foreach (glob("$dir/*") as $file) unlink($file);
	rmdir($dir);
}
