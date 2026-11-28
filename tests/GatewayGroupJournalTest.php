<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Gateways\GatewayGroup;
use FreeSense\Network\Gateways\GatewayGroupActivation;
use FreeSense\Network\Gateways\GatewayGroupGeneration;
use FreeSense\Network\Gateways\GatewayGroupJournal;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Routing\StaticRouting;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function check(bool $ok,string $reason): void { if (!$ok) throw new LogicException($reason); }
if (($argv[1] ?? null) === 'writer') {
	[,,$dir,$draft,$expected] = $argv;
	$store = new ConfigurationStore($dir);
	$service = new GatewayGroupActivation($store);
	try { $store->withLockedDocument(fn(DOMDocument $doc): array => $service->apply($doc,$draft,$expected)); }
	catch (DomainException) { exit(9); }
	exit(0);
}
$dir = realpath(sys_get_temp_dir()).'/fs-group-journal-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><wan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr>'
		.'<subnet>24</subnet><upstream4>192.0.2.254</upstream4></wan></interfaces></freesense>');
	GatewayGroups::save($doc,GatewayGroups::draft($doc)['revision'],null,['name'=>'DefaultChoice','members'=>[['gateway'=>'wan4','tier'=>1]]]);
	$store->save($doc->saveXML());
	$before = $store->read();
	$journal = new GatewayGroupJournal($dir);
	$empty = $journal->read();
	$draft = GatewayGroups::draft($doc)['revision'];
	$children = [];
	for ($i=0;$i<2;$i++) {
		$child = proc_open([PHP_BINARY,__FILE__,'writer',$dir,$draft,$empty['revision']],
			[0=>['file','/dev/null','r'],1=>['file','/dev/null','w'],2=>STDERR],$pipes);
		check(is_resource($child),'Could not open the competing approval fixture.');
		$children[] = $child;
	}
	$results = array_map(proc_close(...),$children);
	sort($results);
	check($results === [0,9] && $journal->read()['sequence'] === 1 && $store->read() === $before,
		'Two competing group approvals committed or the firewall configuration was rewritten.');
	// Maximum same-family catalog: 64 named gateways plus the independently approved IPv4 System default.
	$members = $gateways = [];
	for ($n=1;$n<=StaticRouting::MAX_GATEWAYS;$n++) {
		$id = sprintf('%032x',$n);
		$link = ['gateway'=>'192.0.2.'.($n+1),'role'=>'lan','device'=>'em0','primary'=>'192.0.2.1','prefix'=>24];
		$gateways[$id] = ['link'=>$link,'monitor_disabled'=>false];
		$members[] = ['gateway'=>$id,'tier'=>1,'vip'=>str_repeat('f',32)];
	}
	$members[] = ['gateway'=>'wan4','tier'=>GatewayGroup::MAX_TIER];
	$gateways['wan4'] = ['link'=>['gateway'=>'198.51.100.254','role'=>'wan','device'=>'em1','primary'=>'198.51.100.1','prefix'=>24],'monitor_disabled'=>false];
	$vip = [str_repeat('f',32)=>['role'=>'lan','device'=>'em0','address'=>'192.0.2.254','primary'=>'192.0.2.1','prefix'=>24]];
	$groups = [];
	for ($n=1;$n<=GatewayGroups::MAX;$n++) {
		$groups[] = ['id'=>sprintf('%032x',100+$n),'name'=>'Group_'.$n,'trigger'=>'down','members'=>$members,'description'=>str_repeat('x',128)];
	}
	$large = GatewayGroupGeneration::fromInput(['groups'=>$groups,'gateways'=>$gateways,'virtual_ips'=>$vip]);
	$one = $journal->read();
	$two = $journal->update($one['revision'],static fn()=>$large);
	$groups[0]['trigger'] = 'downloss';
	$next = GatewayGroupGeneration::fromInput(['groups'=>$groups,'gateways'=>$gateways,'virtual_ips'=>$vip]);
	$journal->update($two['revision'],static fn()=>$next);
	try {
		$journal->update($two['revision'],static fn()=>throw new LogicException('A stale writer reached the transition callback.'));
		throw new LogicException('A stale writer returned success.');
	} catch (DomainException) {}
	$record = $journal->read();
	check($record['approved']->digest === $next->digest && $record['previous']->digest === $large->digest,'Largest two-generation receipt exceeded its ownership limit.');
	$path = $dir.'/gateway-group-approval.json';
	$data = file_get_contents($path);
	PrivateFile::replace($path,substr($data,0,-40));
	try { $journal->read(); throw new LogicException('Accepted a truncated approval file.'); } catch (JsonException) {}
	PrivateFile::replace($path,$data);
	rename($path,$dir.'/other.json');
	symlink($dir.'/other.json',$path);
	try { $journal->read(); throw new LogicException('Accepted a redirected approval file.'); } catch (RuntimeException) {}
} finally {
	foreach (glob($dir.'/*') as $file) unlink($file);
	rmdir($dir);
}
echo "Competing locked approvals, idempotence, full two-slot catalog, truncation and redirected journal checks passed.\n";
