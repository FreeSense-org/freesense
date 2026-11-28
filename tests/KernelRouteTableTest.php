<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Network\Routing\IpRouteTable;
use FreeSense\Network\Routing\KernelRouteTable;
use FreeSense\Network\Routing\RouteTableFilter;
use FreeSense\Network\Routing\RouteNameLookup;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
require_once __DIR__.'/FakeNetworkFacts.php';
$row = static fn(string $dest,string $gw,string $dev,string $flags='UGS')=>['destination'=>$dest,'gateway'=>$gw,'interface-name'=>$dev,
	'flags'=>$flags,'nhop-kidx'=>17,'metric'=>1,'weight'=>1,'ignored_kernel_property'=>'private'];
$rows=[4=>[$row('default','192.0.2.2','tap1'),$row('10.5.0.0/16','192.0.2.2','tap1'),$row('10.5.0.0/16','192.0.2.3','tap1'),
	$row('192.0.2.0/24','link#133','tap1','U'),$row('127.0.0.1','link#1','lo0','UH')],
	6=>[$row('default','fe80::2%tap1','tap1'),$row('fe80::%tap1/64','link#133','tap1','U'),$row('fe80::1234%lo0','link#1','lo0','UH'),
	$row('2001:db8:9::1','fe80::2%tap1','tap1','UGHS')]];
$native=static fn(string $dest,int $prefix,string $gw,string $dev,array $flags=['U','G','S'])=>['destination'=>$dest,'prefix'=>$prefix,'gateway'=>$gw,
	'flags'=>$flags,'interface'=>$dev,'mtu'=>0,'weight'=>1,'metric'=>1,'expire'=>0,'nhop'=>0,'nhop_kidx'=>17];
$facts=new FakeNetworkFacts();
$facts->routes=['inet'=>[$native('0.0.0.0',0,'192.0.2.2','tap1'),$native('10.5.0.0',16,'192.0.2.2','tap1'),$native('10.5.0.0',16,'192.0.2.3','tap1'),
	$native('192.0.2.0',24,'link#133','tap1',['U']),$native('127.0.0.1',32,'link#1','lo0',['U','H'])],
	'inet6'=>[$native('::',0,'fe80::2','tap1'),$native('fe80::',64,'link#133','tap1',['U']),$native('fe80::1234',128,'link#1','lo0',['U','H']),
	$native('2001:db8:9::1',128,'fe80::2','tap1',['U','G','H','S'])]];
$strip=static fn(array $list):array=>array_map(static function(array $r):array{
	$r=array_intersect_key($r,array_flip(['destination','gateway','flags','interface-name','nhop-kidx','metric','weight'])); ksort($r); return $r; },
	$list);
$read=new KernelRouteTable(static function(int $family) use ($facts):array {
	return (new IpRouteTable($family,$facts))->entries(0,wide:true);
});
$filter=static fn(array $query)=>RouteTableFilter::fromInput($query,['wan'=>'tap1','loopback'=>'lo0']);
$four=$read->read($filter(['network'=>'10.5.0.0/16','interface'=>'wan','limit'=>'1']));
if ($four['total']!==5 || $four['matched']!==2 || count($four['rows'])!==1 || !$four['truncated'] || $four['defaults']!==['192.0.2.2']
	|| isset($four['rows'][0]['ignored_kernel_property']) || $four['rows'][0]['nextHop']!==17) throw new RuntimeException('Invalid multipath, network, or limited projection.');
$six=$read->read($filter(['family'=>'ipv6','network'=>'fe80::/10','interface'=>'lo0']));
if ($six['matched']!==1 || $six['rows'][0]['destination']!=='fe80::1234%lo0' || $six['defaults']!==['fe80::2%tap1']) throw new RuntimeException('Native scope lost.');
foreach ($facts->asked as $i=>$ask) if ($ask!==[$i===0?'inet':'inet6',0]) throw new RuntimeException('Unexpected FIB invocation.');
foreach ([4,6] as $family) if ($strip((new IpRouteTable($family,$facts))->entries(0,wide:true))!==$strip($rows[$family])) throw new RuntimeException(
	'Native rows lost their netstat shape.');
if ((new IpRouteTable(6,new FakeNetworkFacts()))->entries(0,wide:true)!==[]) throw new RuntimeException('Expected a successful empty snapshot.');
$failing=new FakeNetworkFacts(); $failing->fail=true;
try { (new IpRouteTable(6,$failing))->entries(0,wide:true); } catch (RuntimeException) { $failing=null; }
if ($failing!==null) throw new RuntimeException('Invalid kernel input was interpreted as an empty diagnostic snapshot.');
foreach ([['family'=>'any'],['interface'=>'em0/123'],['network'=>'10.5.0.1/16'],['network'=>'::1'],['limit'=>'1001'],['limit'=>'02']] as $bad) {
	try { $filter($bad); throw new RuntimeException('Accepted invalid filter.'); } catch (InvalidField) {}
}
foreach ([$row('<malformed>','link#1','lo0'),$row('192.0.2.1','invalid','lo0')] as $bad) {
	try { (new KernelRouteTable(fn()=>[$bad]))->read($filter([])); } catch (RuntimeException $e) { if ($e->getMessage()==='Unrecognized numeric route address.') continue; throw $e; }
	throw new RuntimeException('A malformed OS row was shown as valid.');
}
$lookups=[];
$lookup = new RouteNameLookup(static function(array $argv,int $limit) use (&$lookups):CommandOutput {
	$lookups[]=$argv;
	if ($limit!==4096 || array_slice($argv,0,6)!==['/bin/timeout','-k','0.1s','0.2s','/usr/bin/getent','hosts']) {
		throw new LogicException('Unbounded or unexpected native resolver command.');
	}
	return match ($argv[6]) {
		'192.0.2.2' => new CommandOutput(0,"192.0.2.2 Lab-Gateway.example. alias\n"),
		'127.0.0.1' => new CommandOutput(0,"192.0.2.999 bad.example\n127.0.0.1 <bad>\n"),
		'fe80::2' => new CommandOutput(0,"fe80::2 local-edge.example\n"),
		default => new CommandOutput(124,''),
	};
});
$reader=new KernelRouteTable(fn(int $family)=>$rows[$family],$lookup);
if (isset($reader->read($filter([]))['resolutionLimited']) || $lookups!==[]) throw new RuntimeException('Default triggered name lookup.');
$annotated=$reader->read($filter(['resolve'=>'true','limit'=>'2']));
if (count($lookups)!==1 || $annotated['rows'][1]['gatewayName']!=='lab-gateway.example'
	|| $annotated['rows'][1]['gateway']!=='192.0.2.2' || isset($annotated['rows'][1]['destinationName'])) {
	throw new RuntimeException('Names were not limited to visible literal hosts.');
}
$six=$reader->read($filter(['resolve'=>'true','family'=>'ipv6','limit'=>'1']));
if ($six['rows'][0]['gatewayName']!=='local-edge.example' || $six['rows'][0]['gateway']!=='fe80::2%tap1') {
	throw new RuntimeException('Resolved name erased a scoped numerical address.');
}
$four=$reader->read($filter(['resolve'=>'true','interface'=>'loopback']));
if (isset($four['rows'][0]['destinationName'])) throw new RuntimeException('Accepted invalid hostname.');
$many=[];
for($i=1;$i<=30;$i++) $many[]=['destination'=>'198.51.100.'.$i,'gateway'=>'link#1'];
$lookups=[];
$capacity=$lookup->annotate($many);
if (count($lookups)!==24 || $capacity['resolutionLimited']!==true || $capacity['rows']!==$many) {
	throw new RuntimeException('Missing bounded conservative lookup fallback.');
}
try { $filter(['resolve'=>'yes']); throw new RuntimeException('Accepted unrecognized resolve choice.'); } catch (InvalidField) {}
$large=array_fill(0, RouteTableFilter::ALL_ROWS_LIMIT+1,$rows[4][0]);
$all=(new KernelRouteTable(fn()=>$large))->read($filter(['allRows'=>'true']));
if ($all['matched']!==5001 || count($all['rows'])!==5000 || !$all['truncated']) throw new RuntimeException('Unbounded all-rows selection.');
try { $filter(['allRows'=>'yes']); throw new RuntimeException('Accepted invalid row mode.'); } catch (InvalidField) {}
echo "Numeric FIB reads, multipath preservation, zone handling, filters, display limits and failure cases passed.\n";
