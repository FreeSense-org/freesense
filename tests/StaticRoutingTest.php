<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Routing\RouteGateway;
use FreeSense\Network\Routing\StaticRoute;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function check(bool $ok, string $note): void { if (!$ok) throw new RuntimeException($note); }
function rejected(callable $call, string $field): void {
	try { $call(); } catch (InvalidField $e) { check($e->field === $field, "Unexpected {$e->field}: {$e->getMessage()}"); return; }
	throw new RuntimeException("Expected refusal on $field");
}
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces>'
	.'<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>'
	.'<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.254</upstream4>'
	.'<ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6><upstream6>fe80::ff</upstream6></wan>'
	.'<opt1><enable/><if>em2</if><ipaddr>203.0.113.1</ipaddr><subnet>28</subnet></opt1></interfaces><routing6><enable/></routing6>'
	.'<system><hostname>fixture</hostname></system></freesense>');
$rev = static fn() => StaticRouting::draft($doc)['revision'];
$gateway = static fn(string $name,string $role,string $address,bool $enabled=true) => compact('name','role','address','enabled');
$route = static fn(string $destination,string $gateway,bool $enabled=true) => compact('destination','gateway','enabled');
$saveGateway = static fn(array $fields,?string $id=null) => StaticRouting::saveGateway($doc,$rev(),$id,$fields);
$saveRoute = static fn(array $fields,?string $id=null) => StaticRouting::saveRoute($doc,$rev(),$id,$fields);
$initial = StaticRouting::draft($doc);
check(array_keys($initial['gatewayChoices']) === ['wan4','wan6'] && $initial['roles'] === ['lan'=>'em0','wan'=>'em1','opt1'=>'em2'],'Missing static WAN choices.');
foreach (['0.0.0.0/0','::/0','169.254.0.0/16','127.0.0.1','224.0.0.1','10.0.0.1/8','fe80::2','2000::/2','fc00::/6','ff02::/16'] as $blocked) {
	check(StaticRoute::destination($blocked) === null, 'Invalid destination accepted: '.$blocked);
}
foreach (['2001:0db8:5::/64'=>'2001:db8:5::/64','10.0.0.17'=>'10.0.0.17/32','2001:db8::F'=>'2001:db8::f/128','fc00::/7'=>'fc00::/7'] as $raw=>$canonical) {
	check(StaticRoute::destination($raw) === $canonical,'Invalid destination normalization.');
}
foreach (['fe80::','ff02::5','192.0.2.1/24','0.0.0.1','fe80::10%em0','fe80:1::ab','127.0.0.2'] as $address) {
	check(!RouteGateway::validAddress($address),'Invalid next hop accepted.');
}
$ipv4 = $saveGateway($gateway('Lab_4','lan','192.0.2.2'));
$ipv6 = $saveGateway($gateway('Lab_6','wan','fe80::2')+['description'=>'Rack & west']);
$defs = StaticRouting::definitions($doc);
$gatewayPlan = StaticRouting::gatewayBindings($doc,$defs);
check(count($gatewayPlan)===4 && $gatewayPlan[$ipv4['id']]['device']==='em0' && $gatewayPlan['wan6']['gateway']==='fe80::ff','Unused gateway bindings were lost.');
check($defs['gateways'][1]['description']==='Rack & west' && $doc->getElementsByTagName('hostname')->item(0)->textContent==='fixture','Unrelated configuration changed.');
rejected(fn()=>$saveGateway($gateway('Lab_4','lan','192.0.2.3')),'name');
rejected(fn()=>$saveGateway($gateway('wan4','lan','192.0.2.3')),'name');
rejected(fn()=>$saveGateway($gateway('pass','lan','192.0.2.3')),'name');
if (getservbyname('ssh','tcp') !== false) rejected(fn()=>$saveGateway($gateway('ssh','lan','192.0.2.3')),'name');
rejected(fn()=>$saveGateway($gateway('SameAddress','lan','192.0.2.2')),'address');
rejected(fn()=>$saveGateway($gateway('Self','lan','192.0.2.1')),'address');
rejected(fn()=>$saveGateway($gateway('Far','lan','203.0.113.3')),'address');
rejected(fn()=>$saveGateway($gateway('Builtin','wan','198.51.100.254')),'address');
rejected(fn()=>$saveGateway($gateway('Outside','opt1','203.0.113.15')),'address');
rejected(fn()=>$saveGateway($gateway('InvalidRole','opt2','203.0.113.2')),'role');
$first = $saveRoute($route('10.20.0.0/16',$ipv4['id']));
$second = $saveRoute($route('2001:db8:9::/64',$ipv6['id']));
$host = $saveRoute($route('10.20.2.7','wan4'));
$wan6 = $saveRoute($route('2001:db8:a::7','wan6'));
$target = StaticRouting::approved($doc);
check(count($target)===4 && $target[$first['id']]===['destination'=>'10.20.0.0/16','gateway'=>'192.0.2.2','role'=>'lan',
	'device'=>'em0','primary'=>'192.0.2.1','prefix'=>24] && $target[$second['id']]['gateway']==='fe80::2'
	&& $target[$wan6['id']]['gateway']==='fe80::ff' && $target[$host['id']]['destination']==='10.20.2.7/32','Wrong native route plan.');
rejected(fn()=>$saveRoute($route('10.0.1.0/24',$ipv6['id'])),'gateway');
rejected(fn()=>$saveRoute($route('192.0.2.35/32',$ipv4['id'])),'destination');
rejected(fn()=>$saveRoute($route('2001:db8:1::/64',$ipv6['id'])),'destination');
rejected(fn()=>$saveRoute($route('10.20.0.0/16',$ipv4['id'])),'destination');
$spare = $saveRoute($route('10.20.0.0/16','wan4',false));
check(StaticRouting::approved($doc)===$target,'A disabled alternate changed native routes.');
rejected(fn()=>$saveRoute($route('10.20.0.0/16','wan4'),$spare['id']),'destination');
rejected(fn()=>StaticRouting::removeGateway($doc,$rev(),$ipv4['id']),'gateway');
rejected(fn()=>$saveGateway($gateway('Lab_4','lan','192.0.2.2',false),$ipv4['id']),'gateway');
$saveGateway($gateway('Renamed','lan','192.0.2.2'),$ipv4['id']);
check(StaticRouting::approved($doc)===$target,'Display name altered route ownership.');
$oldRevision=$rev();
$doc->getElementsByTagName('if')->item(0)->nodeValue='em7';
try {
	StaticRouting::removeRoute($doc,$oldRevision,$first['id']); throw new RuntimeException('Stale assignment revision was accepted.');
} catch (DomainException) {}
check(StaticRouting::approved($doc)[$first['id']]['device']==='em7','Bound route did not reflect reviewed interface.');
$saveRoute($route('10.20.0.0/16',$ipv4['id'],false),$first['id']);
$saveGateway($gateway('Renamed','lan','192.0.2.2',false),$ipv4['id']);
check(!isset(StaticRouting::approved($doc)[$first['id']]),'Disabled route stayed in native plan.');
StaticRouting::removeRoute($doc,$rev(),$first['id']);
StaticRouting::removeGateway($doc,$rev(),$ipv4['id']);
check(count(StaticRouting::definitions($doc)['gateways'])===1,'Gateway removal failed.');
$late = $saveGateway($gateway('Transit','opt1','203.0.113.2'));
$lateRoute = $saveRoute($route('172.19.0.0/16',$late['id']));
$opt = $doc->getElementsByTagName('opt1')->item(0);
$opt->parentNode->removeChild($opt);
rejected(fn()=>StaticRouting::approved($doc),'role');
$saveRoute($route('172.19.0.0/16',$late['id'],false),$lateRoute['id']);
$saveGateway($gateway('Transit','opt1','203.0.113.2',false),$late['id']);
StaticRouting::removeRoute($doc,$rev(),$lateRoute['id']);
StaticRouting::removeGateway($doc,$rev(),$late['id']);
check(count(StaticRouting::approved($doc))===3,'Operator could not retire a route after its link disappeared.');
$capacity = ['gateways'=>[],'routes'=>[]];
for ($i=0; $i<StaticRouting::MAX_GATEWAYS; $i++) {
	$capacity['gateways'][] = ['id'=>sprintf('%032x',$i+1)] + $gateway('Peer_'.$i,'lan',long2ip(ip2long('10.0.1.1')+$i));
}
for ($i=0; $i<StaticRouting::MAX_ROUTES; $i++) {
	$capacity['routes'][] = ['id'=>sprintf('%032x',1000+$i)] + $route(long2ip(ip2long('172.19.0.1')+$i),$capacity['gateways'][0]['id']);
}
check(count(StaticRouting::normalize($capacity)['routes'])===256,'Maximum supported route count failed.');
foreach (['gateways','routes'] as $area) {
	$over=$capacity;
	$over[$area][] = $over[$area][0];
	try { StaticRouting::normalize($over); throw new RuntimeException('The catalog accepted one excess row.'); }
	catch (InvalidArgumentException $e) { check(str_contains($e->getMessage(), 'row limit'),'The catalog did not check its size before reading extra rows.'); }
}
$example = ['id'=>str_repeat('c',32)] + $gateway('Caption','lan','192.0.2.8');
$label = str_repeat('ø',64);
check(RouteGateway::row($example+['description'=>$label])['description']===$label,'The allowed UTF-8 description was lost.');
rejected(fn()=>RouteGateway::row($example+['description'=>$label.'x']),'description');
echo "Static gateway references, dual-stack targets, limits, disabled rows, conflicts, stale bindings and managed WAN choices passed.\n";
