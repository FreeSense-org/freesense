<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Gateways\GatewayGroup;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function check(bool $ok,string $message): void { if (!$ok) throw new RuntimeException($message); }
function blocked(callable $call,string $field): void {
	try { $call(); } catch (InvalidField $e) { check($field === $e->field,"Expected $field; got {$e->field}."); return; }
	throw new RuntimeException("Expected validation on $field.");
}
$doc = ConfigurationDocument::parse('<freesense format="2.0"><interfaces>'
	.'<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet><ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>'
	.'<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.254</upstream4>'
	.'<ipaddrv6>2001:db8:2::1</ipaddrv6><subnetv6>64</subnetv6><upstream6>fe80::ff</upstream6></wan></interfaces><routing6><enable/></routing6></freesense>');
$routingRev = static fn(): string => StaticRouting::draft($doc)['revision'];
$gateway = ['name'=>'LinkA','enabled'=>true,'role'=>'lan','address'=>'192.0.2.2'];
$a = StaticRouting::saveGateway($doc,$routingRev(),null,$gateway)['id'];
$vip = ['id'=>str_repeat('9',32),'role'=>'lan','address'=>'192.0.2.45'];
$vip6 = ['id'=>str_repeat('d',32),'role'=>'lan','address'=>'2001:db8:1::45'];
VirtualIps::replace($doc,VirtualIps::draft($doc)['revision'],[$vip,$vip6]);
$oldRouting = StaticRouting::draft($doc);
$groupRev = static fn(): string => GatewayGroups::draft($doc)['revision'];
$store = static fn(array $fields, ?string $id = null): array => GatewayGroups::save($doc,$groupRev(),$id,$fields);
$fields = ['name'=>'Uplinks','description'=>'Outbound & central','members'=>[
	['gateway'=>'wan4','tier'=>2],['gateway'=>$a,'tier'=>1,'vip'=>$vip['id']],
]];
$initial = $groupRev();
$id = $store($fields)['id'];
check($groupRev() !== $initial && $oldRouting === StaticRouting::draft($doc),'Saving a group changed the static routing catalog or failed to update its revision.');
$parsed = ConfigurationDocument::parse($doc->saveXML());
$group = GatewayGroups::entries($parsed)[$id];
check($group->fields() === ['id'=>$id,'name'=>'Uplinks','trigger'=>'down','members'=>$fields['members'],'description'=>$fields['description']],
	'Member or XML field order or defaults changed.');
check($store($fields,$id)['revision'] === $groupRev(),'Identical group save changed revision.');
$review = GatewayGroups::review($parsed,$group);
check(array_keys($review) === ['wan4',$a] && $review[$a]['local_address'] === '192.0.2.45' && $review['wan4']['local_address'] === '198.51.100.1'
	&& $review[$a]['link']['device'] === 'em0' && !$review[$a]['monitor_disabled'],'Review mixed up a next hop and local endpoint.');
foreach (['keep','kill',''] as $mode) {
	$store($fields+['keep_failover_states'=>$mode],$id);
	check(GatewayGroups::entries($doc)[$id]->keepFailoverStates === $mode,'Recovery preference did not round trip.');
}
foreach (['LinkA','linka','UPLINKS','pass','wan4'] as $name) blocked(fn()=>$store(array_replace($fields,['name'=>$name])),'name');
blocked(fn()=>$store(array_replace($fields,['name'=>'Renamed']),$id),'name');
blocked(fn()=>$store($fields+['id'=>$id],$id),'id');
blocked(fn()=>$store($fields+['trigger'=>'nope'],$id),'trigger');
blocked(fn()=>$store($fields+['keep_failover_states'=>null],$id),'keep_failover_states');
blocked(fn()=>$store(array_replace($fields,['description'=>str_repeat('é',65)]),$id),'description');
$sole = ['gateway'=>$a,'tier'=>1];
foreach ([[],[$sole,$sole],[['gateway'=>'wan6','tier'=>1],$sole],[['gateway'=>str_repeat('f',32),'tier'=>1]],
	[[$a,1]],[array_replace($sole,['tier'=>'1'])],[array_replace($sole,['tier'=>0])],[array_replace($sole,['tier'=>6])],
	[$sole+['vip'=>$vip6['id']]], [['gateway'=>'wan4','tier'=>2,'vip'=>$vip['id']]],
	[$sole+['unexpected'=>1]],array_fill(0,GatewayGroup::MAX_MEMBERS+1,$sole)] as $members) {
	blocked(fn()=>$store(array_replace($fields,['members'=>$members]),$id),'members');
}
check(GatewayGroups::entries($doc)[$id]->members === $fields['members'],'Failed group requests changed the saved fields.');
blocked(fn()=>StaticRouting::removeGateway($doc,$routingRev(),$a),'gateway');
blocked(fn()=>StaticRouting::saveGateway($doc,$routingRev(),$a,array_replace($gateway,['enabled'=>false])),'gateway');
blocked(fn()=>StaticRouting::saveGateway($doc,$routingRev(),$a,array_replace($gateway,['role'=>'wan','address'=>'198.51.100.2'])),'gateway');
blocked(fn()=>StaticRouting::saveGateway($doc,$routingRev(),$a,array_replace($gateway,['address'=>'2001:db8:1::2'])),'gateway');
blocked(fn()=>StaticRouting::saveGateway($doc,$routingRev(),null,array_replace($gateway,['name'=>'UPLINKS','address'=>'192.0.2.3'])),'name');
blocked(fn()=>VirtualIps::replace($doc,VirtualIps::draft($doc)['revision'],[$vip6]),'addresses');
blocked(fn()=>VirtualIps::replace($doc,VirtualIps::draft($doc)['revision'],[array_replace($vip,['role'=>'wan','address'=>'198.51.100.45']),$vip6]),'addresses');
$saved = $groupRev();
StaticRouting::saveGateway($doc,$routingRev(),$a,array_replace($gateway,['name'=>'RenamedLink']));
try { GatewayGroups::save($doc,$saved,$id,$fields); throw new RuntimeException('Accepted a stale gateway revision.'); } catch (DomainException) {}
$saved = $groupRev();
$doc->getElementsByTagName('if')->item(0)->textContent = 'em5';
try { GatewayGroups::remove($doc,$saved,$id); throw new RuntimeException('Accepted a stale device revision.'); } catch (DomainException) {}
check(GatewayGroups::review($doc,$group)[$a]['binding'] !== $review[$a]['binding'],'Device drift reused the approved group input.');
$xml = $doc->saveXML();
foreach ([str_replace('<tier>1</tier>','<tier>01</tier>',$xml),str_replace('<tier>1</tier>','<tier>1</tier><tier>2</tier>',$xml),
	str_replace('<group>','<group extra="yes">',$xml),str_replace('</group>','<bogus/></group>',$xml),
	str_replace('</gateway_groups>','</gateway_groups><gateway_groups/>',$xml)] as $bad) {
	try { GatewayGroups::entries(ConfigurationDocument::parse($bad)); throw new RuntimeException('Accepted malformed XML.'); } catch (InvalidArgumentException) {}
}
$wan6 = $store(['name'=>'V6','members'=>[['gateway'=>'wan6','tier'=>5]]])['id'];
check(GatewayGroups::review($doc,GatewayGroups::entries($doc)[$wan6])['wan6']['link']['gateway'] === 'fe80::ff','IPv6 scoped next hop lost its identity.');
$lan = $doc->getElementsByTagName('lan')->item(0);
$lan->parentNode->removeChild($lan);
GatewayGroups::remove($doc,$groupRev(),$id);
check(!isset(GatewayGroups::entries($doc)[$id]),'A removed interface prevented group withdrawal.');
$capacity = [];
for ($i=1;$i<=GatewayGroup::MAX_MEMBERS;$i++) $capacity[] = ['gateway'=>sprintf('%032x',$i),'tier'=>5];
check(count(GatewayGroup::fromFields(['id'=>$id,'name'=>'Example','members'=>$capacity])->members) === GatewayGroup::MAX_MEMBERS,'Declared maximum rows refused.');
$records = '';
for ($i=1;$i<=GatewayGroups::MAX+1;$i++) {
	$records .= '<group><id>'.sprintf('%032x',$i).'</id><name>Group_'.$i.'</name><member><gateway>wan4</gateway><tier>1</tier></member></group>';
	if ($i < GatewayGroups::MAX) continue;
	$document = ConfigurationDocument::parse('<freesense format="2.0"><gateway_groups>'.$records.'</gateway_groups></freesense>');
	if ($i === GatewayGroups::MAX) check(count(GatewayGroups::entries($document)) === GatewayGroups::MAX,'Rejected the maximum group catalog.');
	else {
		try { GatewayGroups::entries($document); throw new RuntimeException('Exceeded the gateway group catalog limit.'); } catch (InvalidArgumentException) {}
	}
}
echo "Gateway group XML, identifiers, tiers, family and VIP dependencies, revisions, dual-stack bindings and safe withdrawal passed.\n";
