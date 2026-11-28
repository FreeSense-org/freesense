<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Gateways\GatewayQualityHistory;
require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';

function expectHistory(bool $pass, string $message): void { if (!$pass) throw new RuntimeException($message); }
$dir = realpath(sys_get_temp_dir()).'/fs-quality-'.bin2hex(random_bytes(8));
$history = new GatewayQualityHistory($dir);
$origin = 1728000000; // UTC day boundary.
$target = ['name'=>'Campus','binding'=>hash('sha256','original'),'source'=>'192.0.2.1','metrics'=>[1.5,0.5,0]];
$targets = ['wan4'=>$target];
try {
	$empty = ['range'=>'1h','step'=>null,'t'=>[],'gateways'=>[]];
	expectHistory($history->read('1h',$origin,$targets)===$empty && !file_exists($dir),'First GET created storage.');
	$history->record($origin,[]);
	$paused=$targets;
	$paused['wan4']['source']=$paused['wan4']['metrics']=null;
	$history->record($origin,$paused);
	expectHistory(!file_exists($dir),'Unconfigured or unmeasured gateways wrote a first-boot archive.');
	for ($i=1;$i<=60;$i++) {
		// Thirty known minutes, half of them without replies. Unknown RTT and measured loss consolidate separately.
		$row=$target;
		$row['metrics']=match (true) {$i<=15=>[1.5,0.5,0],$i<=30=>[null,null,100],default=>null};
		$history->record($origin+$i*60,['wan4'=>$row]);
	}
	$now=$origin+3600;
	foreach (GatewayQualityHistory::RANGES as $range=>[$period,$step]) {
		$view=$history->read($range,$now+27,$targets);
		if ($range==='10m') {
			expectHistory($view['step']===60 && $view['gateways']->Campus['loss']===array_fill(0,10,null),
				'A known gateway with an entirely unmeasured window lost its scope or reported measured loss.');
			continue;
		}
		expectHistory($view['step']===$step && count($view['t'])===intdiv($period,$step) && end($view['t'])===$now,'Range failed '.$range);
		$row=$view['gateways']->Campus;
		if ($range==='1h') expectHistory($row['delay'][0]===1.5 && $row['stddev'][14]===0.5 && $row['delay'][15]===null &&
			$row['loss'][15]==100 && $row['loss'][30]===null,'Raw loss, RTT or gaps changed.');
		if ($step===3600) expectHistory(end($row['loss'])==50 && end($row['delay'])===null,'Half-known boundary/jitter consolidation changed.');
	}
	$renamed=$targets; $renamed['wan4']['name']='West';
	expectHistory(isset($history->read('1h',$now,$renamed)['gateways']->West),'Rename lost approved ID.');
	$changed=$targets; $changed['wan4']['binding']=hash('sha256','rebind');
	expectHistory($history->read('1h',$now,$changed)===$empty,'Rebinding disclosed prior history.');
	$changed=$targets; $changed['wan4']['source']='192.0.2.2';
	expectHistory($history->read('1h',$now,$changed)===$empty,'Changed probe source inherited a series.');
	$history->record($now,$changed); $history->record($now-120,$changed);
	expectHistory(isset($history->read('1h',$now,$targets)['gateways']->Campus),'Duplicate minute or clock rewind changed history.');
	$paused=$targets; $paused['wan4']['source']=$paused['wan4']['metrics']=null;
	$history->record($now+60,$paused);
	expectHistory(isset($history->read('1h',$now+60,$paused)['gateways']->Campus),'Monitoring opt-out removed history.');
	$db=new SQLite3($dir.'/quality.sqlite');
	$db->exec('BEGIN IMMEDIATE');
	expectHistory(isset($history->read('1h',$now+60,$paused)['gateways']->Campus),'Read blocked during a reserved write.');
	$db->exec('ROLLBACK');
	$history->record($now+120,$changed);
	expectHistory($history->read('1h',$now+120,$targets)===$empty && $db->querySingle('SELECT count(*) FROM series')===1
		&& $db->querySingle('SELECT count(*) FROM quality')===4,'Rebind did not retire the previous generation.');
	$history->record($now+180,[]);
	expectHistory($db->querySingle('SELECT count(*) FROM quality')===0,'Retired gateway data survived removal.');
	$maximum=[];
	for ($i=0;$i<66;$i++) $maximum['id'.$i]=['name'=>'Gateway'.$i]+$target;
	$history->record($now+240,$maximum);
	expectHistory(count((array)$history->read('10m',$now+240,$maximum)['gateways'])===66,'Capacity was too low.');
	try {
		$history->record($now+300,$maximum+['extra'=>$target]);
		throw new LogicException('Accepted a 67th gateway.');
	} catch (InvalidArgumentException) {}
	$later=$now+2286*86400;
	$history->record($later,$maximum);
	expectHistory($db->querySingle('SELECT count(*) FROM quality')===66*4,'Inactive time did not prune all resolution tiers.');
	$db->close();
	unlink($dir.'/quality.sqlite');
	file_put_contents($dir.'/quality.sqlite','wrong format'); chmod($dir.'/quality.sqlite',0600);
	try {
		$history->read('1h',$later,$maximum);
		throw new LogicException('Read corruption as history.');
	} catch (RuntimeException) {}
	expectHistory(file_get_contents($dir.'/quality.sqlite')==='wrong format','GET repaired or clobbered corrupt private data.');
} finally {
	if (is_dir($dir)) { foreach (glob($dir.'/*') as $file) unlink($file); rmdir($dir); }
}
echo "Gateway history verified five windows, loss and RTT gaps, half-known consolidation, archive retirement, rename, duplicate and backwards clocks, concurrent read, 66-gateway bound and four retention tiers.\n";
