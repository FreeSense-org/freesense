<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dns\{DrillReply,LocalAddressLookup,LookupDiagnostic,LookupName,SystemNameServers};
use FreeSense\System\CommandOutput;
use FreeSense\Validation\{InvalidField,TextFormat};

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function check(bool $condition,string $message):void { if (!$condition) throw new LogicException($message); }
function invalid(callable $operation,string $field):void {
	try { $operation(); } catch (InvalidField $e) { check($e->field===$field,'Wrong invalid field.'); return; }
	throw new LogicException('Expected input to be rejected.');
}
function packet(string $name,string $type,string $records,string $rcode='NOERROR',int $ms=4):string {
	return ";; ->>HEADER<<- opcode: QUERY, rcode: $rcode, id: 8\n;; flags: qr rd ra ; QUERY: 1\n;; QUESTION SECTION:\n;; $name IN $type\n\n"
		.";; ANSWER SECTION:\n$records\n\n;; AUTHORITY SECTION:\n$name 42 IN A 203.0.113.101\n\n;; Query time: $ms msec\n";
}
$target='branch.example'; $chain='alias.example';
$name=LookupName::parse('BRANCH.Example.');
check($name->question===$target && $name->display==='BRANCH.Example.' && TextFormat::DnsLookupHost->accepts('localhost'),'Hostname canonicalization or trailing dot failed.');
check(LookupName::parse('192.0.2.15')->question==='15.2.0.192.in-addr.arpa','IPv4 reverse query changed.');
check(LookupName::parse('123')?->isIp===false,'A numeric single-label hostname is a valid absolute DNS question.');
$v6=LookupName::parse('[2001:db8::1]');
check($v6->query==='2001:db8::1' && $v6->question==='1.'.str_repeat('0.',23).'8.b.d.0.1.0.0.2.ip6.arpa','Bracketed IPv6 reverse query changed.');
check(TextFormat::DnsLookupHost->accepts('xn--bcher-kva.example'),'ASCII IDN labels unavailable.');
if (LookupName::supportsIdn()) {
	check(LookupName::parse('bücher.example')->query==='xn--bcher-kva.example' && LookupName::parse('xn--bcher-kva.example')->display==='bücher.example','IDN roundtrip failed.');
} else {
	check(LookupName::parse('bücher.example')===null,'Unsupported IDN was passed as raw native bytes.');
}
foreach (['','-x','@1.2.3.4','10.5/16','999.2.3.4','[192.0.2.1]','[2001:db8::1]:53','fe80::1%em0','a..','a b.example',"a\0b","a\nb",
	'https://branch.example','a;','x'.str_repeat('a',63).'.example'] as $bad) {
	check(!TextFormat::DnsLookupHost->accepts($bad),'Invalid diagnostic name accepted: '.json_encode($bad));
}
$routed=ConfigurationDocument::parse('<freesense format="2.0"><system><dnsallowoverride/><dnsserver>198.51.100.53</dnsserver><dnsserver>2001:db8::53</dnsserver>'
	.'<dnsserver>fe80::1%em0</dnsserver><dnsserver>-x</dnsserver></system><unbound><enable/><forwarder>192.0.2.89</forwarder></unbound></freesense>');
$accepted=LookupDiagnostic::servers($routed,['198.51.100.53','2001:db8:0::53']);
check($accepted===['127.0.0.1','::1','198.51.100.53','2001:db8::53','fe80::1%em0'],'Nameserver role, order or canonical uniqueness changed.');
$remote=
	ConfigurationDocument::parse(
	'<freesense format="2.0"><system><dnslocalhost>remote</dnslocalhost><dnsserver>198.51.100.53</dnsserver></system><unbound><enable/></unbound></freesense>');
check(LookupDiagnostic::servers($remote,['198.51.100.99'])===['198.51.100.53'],'Remote or explicit DHCP DNS opt-out was ignored.');
foreach (['fe80::1%em0%lo1','198.51.100.53%em1','2001:db8::53%lo0','ff02::1','255.255.255.255','0.0.0.0','::','192.0.2.5:53'] as $bad) check(
	SystemNameServers::address($bad)===null,'Invalid timing server.');
$calls=[];
$runner=new LookupDiagnostic(static function(array $args,int $limit) use (&$calls,$target,$chain):CommandOutput {
	check($limit===DrillReply::MAX_BYTES && array_slice($args,0,3)===['/usr/bin/timeout','-s','KILL']
		&& is_string($args[3]) && (float)$args[3]>0 && (float)$args[3]<=1.5 && $args[4]==='/usr/bin/drill','Unbounded lookup or wrong program.');
	[$q,$type]=array_slice($args,5,2); $server=$args[7]??null; $calls[]=[$q,$type,$server];
	if ($server==='@198.51.100.3') return new CommandOutput(124,packet($q,$type,''));
	if ($server==='@198.51.100.4') return new CommandOutput(0,packet('stray.example.',$type,''));
	if ($server==='@198.51.100.5') return new CommandOutput(1,packet($q,$type,'','SERVFAIL',0));
	if ($server==='@198.51.100.6') throw new RuntimeException('Output exceeded its limit.');
	if ($server!==null) return new CommandOutput(0,packet($q,$type,"$q 30 IN A 192.0.2.66",'NOERROR',12));
	$reply = match ($type) {
		'A'=>"$q 30 IN CNAME $chain.\n$chain. 20 IN A 192.0.2.7\nextra.example. 10 IN A 203.0.113.99",
		'AAAA'=>"$q 30 IN CNAME $chain.\n$chain. 20 IN AAAA 2001:DB8::7",
		'CNAME'=>"$q 30 IN CNAME $chain.",
		'PTR'=>"$q 30 IN PTR PTR.EXAMPLE.",
	};
	return new CommandOutput(0,packet($q,$type,$reply));
});
$view=$runner->run($target,null,['198.51.100.2','198.51.100.3','198.51.100.4','198.51.100.5','198.51.100.6']);
check($view['resolved'] && $view['address']==='192.0.2.7' && $view['answers']===[['type'=>'CNAME','data'=>$chain],['type'=>'A','data'=>'192.0.2.7'],
	['type'=>'AAAA','data'=>'2001:db8::7']],'Forward answers included an unrelated response, duplicates or additional records.');
check(array_column($view['servers'],'query_time_ms')===[12,null,null,0,null] && $view['servers'][1]['query_time']==='No response',
	'Timeout, malformed, zero or oversized response timing changed.');
foreach (['A','AAAA','CNAME'] as $type) {
	$ans=$runner->run($target,$type,[]); check(array_column($ans['answers'],'type')===[$type] && $ans['address']==='192.0.2.7','Typed response changed.');
}
foreach (['192.0.2.15','[2001:db8::1]'] as $literal) {
	$ans=$runner->run($literal,'PTR',['::1']);check($ans['kind']==='ip' && $ans['answers']===[['type'=>'PTR','data'=>'ptr.example']],'Reverse lookup missed its answer.');
	check(end($calls)===[LookupName::parse($literal)->question.'.','PTR','@::1'],'Reverse timing queried a different question.');
}
$count=count($calls);
invalid(fn()=>$runner->run('999.0.0.9',null,[]),'hostname');
invalid(fn()=>$runner->run('192.0.2.5','AAAA',[]),'type');
invalid(fn()=>$runner->run('host.example','PTR',[]),'type');
invalid(fn()=>$runner->run('host.example','TXT',[]),'type');
check(count($calls)===$count,'Invalid fields spawned a native query.');
$negative=new LookupDiagnostic(static fn($argv)=>new CommandOutput(0,packet($argv[5],$argv[6],'','NXDOMAIN')));
check($negative->run($target,null,[])['resolved']===false,'A negative DNS response was reported as a match.');
$unavailable=new LookupDiagnostic(static fn()=>new CommandOutput(127,''));
try { $unavailable->run($target,'A',[]); throw new LogicException('Missing drill appeared to answer.'); }
catch (RuntimeException $e) { check(str_contains($e->getMessage(),'unavailable'),'Missing program did not report unavailability.'); }
foreach ([
	packet('wrong.example.','A',''),packet('branch.example.','AAAA',''),packet('branch.example.','A','','SERVFAIL'),
	packet('branch.example.','A','branch.example. 60 IN CNAME branch.example.'),
	packet('branch.example.','A',"branch.example. 50 IN CNAME other.example.\nbranch.example. 30 IN A 192.0.2.3"),
	str_repeat('a',DrillReply::MAX_BYTES+1), str_replace('qr rd','qr tc rd',packet('branch.example.','A','')),
] as $refused) check(LocalAddressLookup::addresses($refused,$target,'A')===null,'Firewall alias retained an invalid DNS reply.');
check(LocalAddressLookup::addresses(packet('branch.example.','PTR','branch.example. 30 IN PTR x.example.'),$target,'PTR')===null,'Firewall DNS lookup widened to PTR.');
echo 'DNS lookup normalized names and PTR queries, type restrictions, bounded native commands, per-server timing, reply provenance and resolver separation passed. Native PHP intl '
	.(LookupName::supportsIdn()?'present':'unavailable').".\n";
