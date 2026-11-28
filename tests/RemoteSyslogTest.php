<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Diagnostics\{DiagnosticSources, SnapshotCollector};
use FreeSense\System\{RemoteSyslog,SyslogForwarding,SyslogTarget};
use FreeSense\Validation\{InvalidField,TextFormat};

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
function expectRemote(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}
function invalidRemote(callable $op, string $field): void {
	try { $op(); } catch (InvalidField $e) { expectRemote($e->field===$field,'Unexpected invalid field '.$e->field); return; }
	throw new LogicException('Accepted invalid '.$field);
}
function remoteDoc(string $content=''): DOMDocument {
	return ConfigurationDocument::parse('<freesense format="2.0">'.$content.'</freesense>');
}
$other = '<reverse/><nentries>75</nentries><filter_settings><cronorder>forward</cronorder></filter_settings>';
$doc=remoteDoc('<syslog>'.$other.'</syslog>');
$default=['enable'=>false,'servers'=>[],'sourceip'=>'','ipproto'=>'ipv4','contents'=>[]];
$fresh=RemoteSyslog::draft($doc);
expectRemote((bool)preg_match('/^[0-9a-f]{64}$/D',$fresh['revision']) && $fresh===['revision'=>$fresh['revision']]+$default
	&& $fresh===RemoteSyslog::draft(remoteDoc()),'Fresh settings or field ownership changed.');
$disabled=SyslogForwarding::forSettings(RemoteSyslog::fromDocument($doc),[]);
expectRemote($disabled->config==='' && $disabled->bindArgs===[],'Fresh appliance enabled remote delivery.');
$valid = ['192.0.2.9'=>'192.0.2.9','192.0.2.9:514'=>'192.0.2.9','Log.Example.:65535'=>'log.example.:65535',
	'collector'=>'collector','[2001:db8:0::9]:1'=>'[2001:db8::9]:1','2001:db8::6'=>'2001:db8::6','[::1]'=>'::1',
	'[fe80::1%em0]:1514'=>'[fe80::1%em0]:1514','xn--bcher-kva.test'=>'xn--bcher-kva.test'];
foreach ($valid as $input=>$value) expectRemote(TextFormat::SyslogTarget->accepts($input) && SyslogTarget::parse($input)->value()===$value, 'Valid target '.$input);
foreach (['','123','0x7f000001','0x7f.0.0.1','01.02.03.04','1.2.3.999','example:0','example:65536','example:00514','-name','foo+bar',
	'[collector]','[192.0.2.1]','[::1]:','[fe80::1%em0%a]','fe80::2','[::]:514','0.0.0.0','224.0.0.1','[ff00::1]','*.*',
	'@collector','not/a/dns','some..host',str_repeat('a',64).'.test',"host\n*.* @other",' collector','collector:syslog'] as $bad) {
	expectRemote(!TextFormat::SyslogTarget->accepts($bad),'Accepted invalid syslog target '.json_encode($bad));
}
$bindings=['ipv4'=>['lan/192.0.2.1'=>['address'=>'192.0.2.1','device'=>'em0','label'=>'LAN IPv4']],
	'ipv6'=>['lan/fe80::10%em0'=>['address'=>'fe80::10%em0','device'=>'em0','label'=>'Local'],
		'lan/2001:db8::1'=>['address'=>'2001:db8::1','device'=>'em0','label'=>'LAN IPv6'],
		'opt1/2001:db8::15'=>['address'=>'2001:db8::15','device'=>'em1','label'=>'OPT1 IPv6']]];
expectRemote(RemoteSyslog::sourceChoices($bindings)===[''=>'Default (any)','lan'=>'LAN','192.0.2.1'=>'LAN IPv4','2001:db8::1'=>'LAN IPv6',
	'opt1'=>'OPT1','2001:db8::15'=>'OPT1 IPv6'],'Source picker exposed an unusable local scope or missed a role.');
$fields=['enable'=>true,'servers'=>['Collector.Example:1514','local.example:514','peer.example:1514'],'sourceip'=>'lan','ipproto'=>'ipv6','contents'=>['auth','filter']];
$save=static fn(array $v,array $b) => RemoteSyslog::replace($doc,RemoteSyslog::draft($doc)['revision'],$v,$b);
$on=$save($fields,$bindings);
expectRemote($on['servers']===['collector.example:1514','local.example','peer.example:1514'] && $on['contents']===['filter','auth']
	&& str_contains($doc->saveXML(),$other),'Persistence, normalized selections or adjacent local settings changed.');
$settings=RemoteSyslog::fromDocument($doc);
$forward=SyslogForwarding::forSettings($settings,$bindings);
expectRemote($forward->bindArgs===['-6','-b','[2001:db8::1]'] && substr_count($forward->config,"\t@")===6
	&& str_contains($forward->config,"!filterlog\n*.*\t@collector.example:1514\n")
	&& str_contains($forward->config,"auth.*;authpriv.*\t@peer.example:1514\n") && !str_contains($forward->config,'/var/log/'),
		'Category isolation, target order, bind args or local disposition changed.');
expectRemote($settings->sourceAddress(['ipv4'=>$bindings['ipv4']])==='192.0.2.1','Missing preferred family did not fall back.');
$addresses =
	"em0: flags=1<UP> mtu 1500\n\tinet 192.0.2.55/24\n\tinet 192.0.2.1/24\nlo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1/8\n\tinet6 ::1/128\n";
$sources = new DiagnosticSources(IfconfigFixture::collector(static fn()=>$addresses));
$assigned = remoteDoc('<interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>');
$observed = $sources->bindings($assigned,true);
expectRemote($settings->sourceAddress($observed)==='192.0.2.1' && RemoteSyslog::sourceChoices($observed)['lo0']==='Localhost'
	&& !isset($sources->bindings($assigned)['ipv4']['lo0/127.0.0.1']), 'Configured primary, actual localhost or diagnostics opt-in changed.');
$loopDoc=remoteDoc();
RemoteSyslog::replace($loopDoc,RemoteSyslog::draft($loopDoc)['revision'],array_replace($fields,['sourceip'=>'lo0']),$observed);
expectRemote(SyslogForwarding::forSettings(RemoteSyslog::fromDocument($loopDoc),$observed)->bindArgs===['-6','-b','[::1]'],'Localhost binding lost its explicit address.');
invalidRemote(fn()=>SyslogForwarding::forSettings($settings,[]),'sourceip');
$before=$doc->saveXML();
foreach ([
	['enable','true'],['servers',[]],['servers',[1]],['servers',['127.0.0.1','127.0.0.2','127.0.0.3','127.0.0.4']],
	['servers',['[2001:db8:0::1]:514','2001:db8::1']],['servers',['Collector','collector:514']],['servers',['invalid #comment']],['servers',['192.0.2.9','[2001:db8::9]:1514']],
	['ipproto','auto'],['sourceip','lo0'],['sourceip','lan/192.0.2.1'],['sourceip','192.0.2.99'],['contents',['auth','auth']],
	['contents',['all','filter']],['contents',['untrusted']],['contents',[[]]],
] as [$field,$bad]) invalidRemote(fn()=>$save(array_replace($fields,[$field=>$bad]),$bindings),$field);
try { RemoteSyslog::replace($doc,$fresh['revision'],$fields,$bindings); throw new LogicException('Stale edit succeeded.'); } catch (DomainException) {}
expectRemote($doc->saveXML()===$before,'Failed validation changed unrelated or remote settings.');
foreach (RemoteSyslog::CATEGORIES as $category) {
	$save(array_replace($fields,['sourceip'=>'','contents'=>[$category]]),[]);
	$config=SyslogForwarding::forSettings(RemoteSyslog::fromDocument($doc),[],'warning');
	expectRemote($config->bindArgs===[] && str_contains($config->config,"\t@local.example\n") && str_ends_with($config->config,"!*\n+*\n:*\n"), 'Native rendering for '.$category);
}
$save(array_replace($fields,['sourceip'=>'192.0.2.1','contents'=>['all']]),$bindings);
$all=SyslogForwarding::forSettings(RemoteSyslog::fromDocument($doc),$bindings);
expectRemote($all->bindArgs===['-4','-b','192.0.2.1'] && substr_count($all->config,"*.*\t@")===3 && !str_contains($all->config,'!filterlog'),
	'Everything must emit one unrestricted action per server.');
$save(array_replace($fields,['contents'=>[]]),$bindings);
expectRemote(SyslogForwarding::forSettings(RemoteSyslog::fromDocument($doc),[])->config==='', 'Empty selection forwarded messages.');
$off=$save(array_replace($fields,['enable'=>false]),[]);
expectRemote(!$off['enable'] && $off['servers']===[] && $off['sourceip']==='lan' && $off['contents']===['filter','auth']
	&& str_contains($doc->saveXML(),$other),'Disable failed on stale source or retained remote servers.');
foreach (['<syslog/><syslog/>','<syslog><enable x="1"/></syslog>','<syslog><ipproto>ipv4</ipproto><ipproto>ipv6</ipproto></syslog>',
	'<syslog><enable/><remoteserver><bad/></remoteserver></syslog>'] as $bad) {
	try { RemoteSyslog::draft(remoteDoc($bad)); throw new LogicException('Malformed XML accepted.'); } catch (InvalidArgumentException) {}
}
echo "Remote syslog defaults, three ordered destinations, typed address and port rules, 12 category selectors, preferred/fallback source, disable, revision and neighbouring XML ownership passed.\n";
