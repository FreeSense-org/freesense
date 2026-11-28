<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\{ConfigurationStore,PrivateFile};
use FreeSense\System\{RemoteSyslog,RemoteSyslogGeneration,RemoteSyslogService};

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function remoteCheck(bool $ok,string $message): void { if (!$ok) throw new LogicException($message); }
function remoteRefuses(callable $op,string $class): void {
	try { $op(); } catch (Throwable $error) { if ($error instanceof $class) return; throw $error; }
	throw new LogicException('Accepted unexpected change, expected '.$class);
}
$dir=realpath(sys_get_temp_dir()).'/remote-log-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
$store=new ConfigurationStore($dir);
$store->initialize();
$doc=$store->document();
$off=RemoteSyslogGeneration::off();
$installed=null;
$calls=[];
$fail=false;
$bindings=['ipv4'=>['lan/192.0.2.2'=>['address'=>'192.0.2.2','device'=>'em1','primary'=>true]]];
$expected=$bindings;
$match=static function (?RemoteSyslogGeneration $value) use (&$installed,$off): bool {
	return $installed===$value?->id || $value===null && $installed===$off->id;
};
$service=new RemoteSyslogService($store,static function () use (&$bindings): array { return $bindings; },$match,
	static function (?RemoteSyslogGeneration $from,RemoteSyslogGeneration $to,bool $recover) use (&$installed,&$calls,&$fail): void {
		$calls[]=[$from?->id,$to->id,$recover]; $installed=$to->id;
		if ($fail && !$recover) throw new RuntimeException('Synthetic native readback failed after reload.');
	});
$state=fn():array=>$service->status($doc);
$rev=fn():string=>RemoteSyslog::draft($doc)['revision'];
$save=fn(array $fields): array=>RemoteSyslog::replace($doc,$rev(),$fields,$expected);
$fields=['enable'=>true,'servers'=>['log.example.test:1514'],'sourceip'=>'lan','ipproto'=>'ipv4','contents'=>['filter']];
$journal=$dir.'/remote-syslog.json';
try {
	remoteCheck($state()===['state'=>'disabled','active'=>null,'pending'=>false,'canRollback'=>false],'Fresh status changed.');
	$service->apply($doc,$rev());
	remoteCheck(!$calls && !file_exists($journal),'Empty installation rewrote the logger.');
	$save($fields);
	remoteCheck($state()['pending'] && !file_exists($journal),'A draft mutated the active logger.');
	remoteRefuses(fn()=>$service->apply($doc,str_repeat('0',64)),DomainException::class);
	$a=$service->apply($doc,$rev());
	remoteCheck($a['state']==='active' && !$a['pending'] && $a['canRollback'] && $a['active']===$installed && count($calls)===1,'First approval is incomplete.');
	$first=$calls;
	$service->apply($doc,$rev());
	remoteCheck($first===$calls,'Idempotent apply changed the daemon.');
	$save(array_replace($fields,['contents'=>['all']]));
	remoteCheck($state()['state']==='active' && $state()['pending'],'Unsaved activation lost the former active status.');
	$fail=true;
	remoteRefuses(fn()=>$service->apply($doc,$rev()),RuntimeException::class);
	remoteCheck(count($calls)===3 && $calls[2][2] && $installed===$a['active'] && $state()['state']==='active','Failed native activation did not restore the old target.');
	$fail=false;
	$b=$service->apply($doc,$rev());
	remoteRefuses(fn()=>$service->rollback($doc,$a['active']),DomainException::class);
	$r=$service->rollback($doc,$b['active']);
	remoteCheck($r['active']===$a['active'] && $r['pending'] && $installed===$a['active'],'Rollback changed the draft or reverted the wrong target.');
	$stable=json_decode(PrivateFile::read($journal,65536),true,flags:JSON_THROW_ON_ERROR);
	$new=RemoteSyslogGeneration::review(RemoteSyslog::fromDocument($doc),$bindings);
	$partial=$stable; $partial['pending']=$new->record();
	PrivateFile::replace($journal,json_encode($partial,JSON_THROW_ON_ERROR)); $installed=$new->id;
	remoteCheck($state()['state']==='pending','Interrupted activation was advertised as healthy.');
	$service->start($doc);
	remoteCheck($installed===$a['active'] && $state()['state']==='active' && $state()['pending'],'Cold recovery activated an unconfirmed draft.');
	$bindings=[]; $service->start($doc);
	remoteCheck($installed===$off->id && $state()['state']==='drift' && $state()['active']===$a['active'],'Missing original source retained active forwarding.');
	$bindings=$expected; $bindings['ipv4']['lan/192.0.2.2']['device']='em9'; $service->start($doc);
	remoteCheck($installed===$off->id,'Source reassignment was silently adopted.');
	$bindings=$expected; $service->start($doc);
	remoteCheck($installed===$a['active'] && $state()['state']==='active','Approved source could not recover.');
	$stableBytes=file_get_contents($journal);
	$installed='foreign'; $before=count($calls);
	remoteRefuses(fn()=>$service->apply($doc,$rev()),DomainException::class);
	remoteCheck(count($calls)===$before && $stableBytes===file_get_contents($journal),'A foreign native policy was overwritten.');
	$installed=$a['active'];
	$broken=$stable; $broken['active']['binding']['role']='opt8';
	PrivateFile::replace($journal,json_encode($broken,JSON_THROW_ON_ERROR));
	remoteRefuses($state,RuntimeException::class);
	PrivateFile::replace($journal,$stableBytes);
	$save(array_replace($fields,['enable'=>false]));
	$disabled=$service->apply($doc,$rev());
	remoteCheck($disabled['state']==='disabled' && !$disabled['pending'] && $service->rollback($doc,$disabled['active'])['active']===$a['active'],
		'Disable or restoring a disabled generation failed.');
	echo "Remote logging approval, exact source binding, idempotence, interrupted activation, native failure compensation, foreign ownership, rollback and cold replay passed.\n";
} finally {
	foreach (array_diff(scandir($dir),['.','..']) as $file) {
		$entry=$dir.'/'.$file;
		if (is_dir($entry)) rmdir($entry); else unlink($entry);
	}
	rmdir($dir);
}
