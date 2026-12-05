<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Fleet\{NodeSnmpTemplate,NodeSyslogTemplate};

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';

function checkSs(bool $ok,string $why): void { if (!$ok) throw new RuntimeException($why); }
function refuseSs(Closure $attempt,string $expected): void {
	try { $attempt(); } catch (Throwable $e) { if ($e instanceof $expected) return; throw $e; }
	throw new RuntimeException("Expected $expected.");
}

$id='node-0123456789abcdef';
$xml='<freesense format="2.0"><system><hostname>node</hostname></system><snmpd><modules><mibii/></modules></snmpd>'
	.'<syslog><sourceip>lan</sourceip><filter/></syslog></freesense>';
$doc=ConfigurationDocument::parse($xml);

// SNMP
$state=NodeSnmpTemplate::snapshot($doc,$id);
checkSs(!$state['enable'] && $state['communityproof']==='' && $state['owner']===null && !$state['conflict'],'Incorrect default SNMP state.');
$body=['template'=>bin2hex(random_bytes(16)),'operation'=>bin2hex(random_bytes(16)),'revision'=>$state['revision'],'enable'=>true,
	'syslocation'=>'Copenhagen','syscontact'=>'noc@example.test','rocommunity'=>'s3cretCommunity'];
$writes=[];$runs=0;
$save=static function(string $value) use (&$writes): void { $writes[]=$value; };
$runtime=static function() use (&$runs): bool { $runs++;return true; };
$apply=static fn(array $request) => NodeSnmpTemplate::commit($doc,$doc->saveXML(),$save,$id,$request,$runtime);
foreach ([['rocommunity'=>'public'],['rocommunity'=>'short'],['syslocation'=>'a"b'],['enable'=>'yes']] as $change) {
	refuseSs(fn() => $apply(array_replace($body,$change)),FreeSense\Validation\InvalidField::class);
}
refuseSs(fn() => $apply($body+['extra'=>1]),InvalidArgumentException::class);
refuseSs(fn() => $apply(array_replace($body,['revision'=>str_repeat('0',64)])),DomainException::class);
$result=$apply($body);
checkSs($result['owner']===$body['template'] && $result['enable'] && !$result['conflict'] && !array_key_exists('rocommunity',$result)
	&& $result['communityproof']===NodeSnmpTemplate::proof('s3cretCommunity'),'SNMP write or secret handling is wrong.');
$text=$doc->saveXML();
checkSs(str_contains($text,'<mibii/>') && str_contains($text,'<bindip>lan</bindip>'),'SNMP write escaped its scope or opened every interface.');
checkSs($apply($body)===$result && count($writes)===1,'Replayed SNMP operation ran again.');
refuseSs(fn() => $apply(array_replace($body,['revision'=>$result['revision'],'template'=>bin2hex(random_bytes(16))])),DomainException::class);
$doc->getElementsByTagName('syslocation')->item(0)->textContent='Elsewhere';
checkSs(NodeSnmpTemplate::snapshot($doc,$id)['conflict'],'A local SNMP change did not flag a conflict.');
NodeSnmpTemplate::release($doc);
checkSs(NodeSnmpTemplate::snapshot($doc,$id)['owner']===null,'Release kept SNMP ownership.');
$clean=ConfigurationDocument::parse($xml);
refuseSs(fn() => NodeSnmpTemplate::commit($clean,$xml,$save,$id,$body,static fn(): bool => false),RuntimeException::class);
checkSs(end($writes)===$xml,'SNMP runtime failure did not restore the previous XML.');
// A configured daemon bound to All keeps its binding.
$bound=ConfigurationDocument::parse(str_replace('<modules>','<bindip>all</bindip><pollport>1161</pollport><modules>',$xml));
NodeSnmpTemplate::commit($bound,$bound->saveXML(),$save,$id,array_replace($body,['revision'=>NodeSnmpTemplate::snapshot($bound,$id)['revision']]),$runtime);
checkSs(substr_count($bound->saveXML(),'<bindip>')===1 && str_contains($bound->saveXML(),'<bindip>all</bindip>'),'A stored SNMP binding was overwritten.');
// Empty community keeps the stored one.
$keep=ConfigurationDocument::parse(str_replace('<modules>','<rocommunity>OldCommunity1</rocommunity><modules>',$xml));
$kept=NodeSnmpTemplate::commit($keep,$keep->saveXML(),$save,$id,array_replace($body,['rocommunity'=>'','revision'=>NodeSnmpTemplate::snapshot($keep,$id)['revision']]),$runtime);
checkSs($kept['communityproof']===NodeSnmpTemplate::proof('OldCommunity1'),'An empty community replaced the stored one.');

// Remote logging
$log=NodeSyslogTemplate::snapshot($doc,$id);
checkSs(!$log['enable'] && $log['contents']===['filter'] && $log['owner']===null && !$log['conflict'],'Incorrect default logging state.');
$lbody=['template'=>bin2hex(random_bytes(16)),'operation'=>bin2hex(random_bytes(16)),'revision'=>$log['revision'],'enable'=>true,
	'servers'=>['192.0.2.9:514','logs.example.test'],'ipproto'=>'ipv4','contents'=>['all']];
$lruns=0;$lwrites=[];
$lsave=static function(string $value) use (&$lwrites): void { $lwrites[]=$value; };
$lruntime=static function() use (&$lruns): bool { $lruns++;return true; };
$bindings=static fn(): array => ['ipv4'=>['lan/1'=>['address'=>'192.0.2.1','label'=>'LAN','primary'=>true]],'ipv6'=>[]];
$lapply=static fn(array $request) => NodeSyslogTemplate::commit($doc,$doc->saveXML(),$lsave,$id,$request,$lruntime,$bindings);
refuseSs(fn() => $lapply(array_replace($lbody,['servers'=>[]])),FreeSense\Validation\InvalidField::class);
refuseSs(fn() => $lapply(array_replace($lbody,['servers'=>['a.test','b.test','c.test','d.test']])),FreeSense\Validation\InvalidField::class);
refuseSs(fn() => $lapply(array_replace($lbody,['contents'=>['bogus']])),FreeSense\Validation\InvalidField::class);
refuseSs(fn() => $lapply($lbody+['sourceip'=>'lo0']),InvalidArgumentException::class);
$lresult=$lapply($lbody);
$ltext=$doc->saveXML();
checkSs($lresult['owner']===$lbody['template'] && $lresult['enable'] && $lresult['contents']===['all'] && str_contains($ltext,'<sourceip>lan</sourceip>')
	&& str_contains($ltext,'<logall/>') && !str_contains($ltext,'<filter/>') && str_contains($ltext,'<snmpd>'),'Logging write escaped its scope.');
checkSs($lapply($lbody)===$lresult && count($lwrites)===1,'Replayed logging operation ran again.');
$doc->getElementsByTagName('remoteserver')->item(0)->textContent='203.0.113.5';
checkSs(NodeSyslogTemplate::snapshot($doc,$id)['conflict'],'A local logging change did not flag a conflict.');
NodeSyslogTemplate::release($doc);
checkSs(NodeSyslogTemplate::snapshot($doc,$id)['owner']===null,'Release kept logging ownership.');
$lclean=ConfigurationDocument::parse($xml);
refuseSs(fn() => NodeSyslogTemplate::commit($lclean,$xml,$lsave,$id,$lbody,static fn(): bool => false,$bindings),RuntimeException::class);
checkSs(end($lwrites)===$xml,'Logging runtime failure did not restore the previous XML.');
echo "Fleet SNMP and remote logging templates: scope, secret handling, validation, replay, drift, release and rollback passed.\n";
