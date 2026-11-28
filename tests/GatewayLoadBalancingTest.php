<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Gateways\GatewayGroupGeneration;
use FreeSense\Network\Gateways\GatewayLoadBalancing;
use FreeSense\Network\Routing\StaticRouting;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function check(bool $ok,string $why):void { if (!$ok) throw new LogicException($why); }
function refuse(callable $op):void {
	try { $op(); } catch (DomainException|InvalidArgumentException) { return; }
	throw new LogicException('Expected refusal.');
}
$doc =
	ConfigurationDocument::parse(
	'<freesense format="2.0"><interfaces><wan><enable/><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><upstream4>192.0.2.254</upstream4></wan></interfaces></freesense>');
$default = GatewayLoadBalancing::draft($doc);
check($default['sticky'] === false,'Sticky connections must default off.');
$active = GatewayLoadBalancing::save($doc,$default['revision'],true);
check($active['sticky'] === true && $active === GatewayLoadBalancing::save($doc,$active['revision'],true),'Sticky setting was not idempotent.');
refuse(fn()=>GatewayLoadBalancing::save($doc,$default['revision'],false));
check(GatewayLoadBalancing::save($doc,$active['revision'],false) === $default,'Off did not restore the historical default.');
$fields = ['name'=>'Alt','enabled'=>true,'role'=>'wan','address'=>'192.0.2.2'];
$save = static fn(?string $id,array $row):array=>StaticRouting::saveGateway($doc,StaticRouting::draft($doc)['revision'],$id,$row);
$g = $save(null,$fields)['id'];
$save($g,$fields+['weight'=>1]);
check(!isset(StaticRouting::definitions($doc)['gateways'][0]['weight']),'Default weight changed legacy definitions.');
$save($g,$fields+['weight'=>30]);
$save($g,$fields+['description'=>'Something else']);
check(StaticRouting::definitions($doc)['gateways'][0]['weight'] === 30,'Blind edit reset weight.');
$groups = static fn()=>GatewayGroups::draft($doc);
$id = GatewayGroups::save($doc,$groups()['revision'],null,['name'=>'Weighted','members'=>[['gateway'=>'wan4','tier'=>1],['gateway'=>$g,'tier'=>1]]])['id'];
$weighted = GatewayGroupGeneration::candidate($doc,$groups()['revision']);
check($weighted->weights === [$g=>30] && $weighted->referenced([$id])->weights===[$g=>30],'Group approval did not retain the reviewed weight.');
foreach ([0,31,'7',null,true] as $bad) refuse(fn()=>$save($g,$fields+['weight'=>$bad]));
$save($g,$fields+['weight'=>1]);
check(!isset(GatewayGroupGeneration::candidate($doc,$groups()['revision'])->input()['weights']),'Reset did not restore the historical group digest.');
echo "Pinned sticky preference, optimistic revision, gateway weight bounds, blind edit, default bytes and immutable weighted groups passed.\n";
