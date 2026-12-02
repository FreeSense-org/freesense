<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Fleet\{NodeDnsTemplate,NodeTimeTemplate};

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';

function checkTime(bool $ok,string $why): void { if (!$ok) throw new RuntimeException($why); }
function refuseTime(Closure $attempt,string $expected): void {
	try { $attempt(); } catch (Throwable $e) { if ($e instanceof $expected) return; throw $e; }
	throw new RuntimeException("Expected $expected.");
}

$xml='<freesense format="2.0"><system><hostname>node</hostname><dnsserver>192.0.2.1</dnsserver></system><ntpd><enable>disabled</enable></ntpd></freesense>';
$doc=ConfigurationDocument::parse($xml);
$id='node-0123456789abcdef';
$dns=NodeDnsTemplate::snapshot($doc,$id);
$state=NodeTimeTemplate::snapshot($doc,$id);
checkTime(!$state['conflict'] && $state['owner']===null && $state['timezone']==='Etc/UTC','Incorrect default time state.');
$body=['template'=>bin2hex(random_bytes(16)),'operation'=>bin2hex(random_bytes(16)),'revision'=>$state['revision'],'timezone'=>'Europe/Copenhagen','timeservers'=>['192.0.2.12','TIME.example.test']];
$writes=[];$runs=0;
$save=static function(string $value) use (&$writes): void { $writes[]=$value; };
$runtime=static function() use (&$runs,&$writes): bool {
	checkTime(!$writes,'A time receipt was visible before runtime verification.');
	$runs++;
	return true;
};
$apply=static fn(array $request) => NodeTimeTemplate::commit($doc,$doc->saveXML(),$save,$id,$request,$runtime);
foreach ([['timezone'=>'../../UTC'],['timeservers'=>[]],['timeservers'=>['one.test','ONE.test']],['timeservers'=>array_fill(0,6,'one.test')],['extra'=>true]] as $change) {
	refuseTime(fn() => $apply(array_replace($body,$change)),InvalidArgumentException::class);
}
refuseTime(fn() => $apply(array_replace($body,['revision'=>str_repeat('0',64)])),DomainException::class);
$result=$apply($body);
checkTime($result['owner']===$body['template'] && !$result['conflict'] && $result['timeservers']===['192.0.2.12','time.example.test']
	&& $dns===NodeDnsTemplate::snapshot($doc,$id) && str_contains($doc->saveXML(),'<enable>disabled</enable>'),'Time write escaped its scope.');
checkTime($apply($body)===$result && $runs===1 && count($writes)===1,'Replayed operation restarted native services.');
refuseTime(fn() => $apply(array_replace($body,['revision'=>$result['revision'],'template'=>bin2hex(random_bytes(16))])),DomainException::class);
$doc->getElementsByTagName('timezone')->item(0)->textContent='Etc/UTC';
checkTime(NodeTimeTemplate::snapshot($doc,$id)['conflict'],'Local changes failed to flag conflict.');
NodeTimeTemplate::release($doc);
checkTime(NodeTimeTemplate::snapshot($doc,$id)['owner']===null && NodeTimeTemplate::snapshot($doc,$id)['timezone']==='Etc/UTC','Release modified local time.');
foreach (['<prefer>192.0.2.1</prefer>','<ispeer>peer.example.test</ispeer>'] as $protected) {
	$local=ConfigurationDocument::parse(str_replace('</ntpd>',$protected.'</ntpd>',$xml));
	checkTime(NodeTimeTemplate::snapshot($local,$id)['conflict'],'Local peer options must block replacement.');
}
$clean=ConfigurationDocument::parse($xml);
refuseTime(fn() => NodeTimeTemplate::commit($clean,$xml,$save,$id,$body,static fn(DOMDocument $d): bool => !$d->getElementsByTagName('fleettime')->length),RuntimeException::class);
checkTime(end($writes)===$xml,'Runtime failure did not restore the previous XML.');
$root=sys_get_temp_dir().'/fleet-time-runtime-'.bin2hex(random_bytes(6));
mkdir($root,0700);
try {
	mkdir($root.'/usr/share/zoneinfo/Europe',0755,true);
	mkdir($root.'/etc',0755,true);
	file_put_contents($root.'/usr/share/zoneinfo/Europe/Copenhagen','test timezone bytes');
	$started=false;$commands=[];
	$runner=static function(array $argv) use ($root,&$started,&$commands): FreeSense\System\CommandOutput {
		$commands[]=$argv;
		if ($argv===['/usr/sbin/tzsetup','-r']) {
			$zone=trim(file_get_contents($root.'/var/db/zoneinfo'));
			copy($root.'/usr/share/zoneinfo/'.$zone,$root.'/etc/localtime');
		} elseif ($argv===['/usr/sbin/service','ntpd','onestatus']) return new FreeSense\System\CommandOutput($started?0:1,'');
		elseif ($argv===['/usr/sbin/service','ntpd','onestart']) $started=true;
		else throw new RuntimeException('Unexpected native time operation.');
		return new FreeSense\System\CommandOutput(0,'');
	};
	$enabled=ConfigurationDocument::parse(str_replace(['</system>','<enable>disabled</enable>'],['<timezone>Europe/Copenhagen</timezone><timeservers>192.0.2.12 time.example.test</timeservers></system>',''],$xml));
	checkTime((new FreeSense\System\GeneralApply($runner,$root))->applyTime($enabled) && $started,'Enabled NTP service status was not verified.');
	$config=file_get_contents($root.'/var/etc/ntpd.conf');
	checkTime(preg_match('/server 192\.0\.2\.12[^\n]*\nserver time\.example\.test/', $config)===1 && str_contains(file_get_contents($root.'/etc/rc.conf.d/ntpd'),'ntpd_enable="YES"'),'The configured upstream order was not rendered.');
} finally {
	$files=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
	foreach ($files as $file) $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
	rmdir($root);
}
echo "Fleet time field scope, validation, drift, replay, local release and rollback passed.\n";
