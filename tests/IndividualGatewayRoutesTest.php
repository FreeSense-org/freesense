<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\GatewayRuleRoutes;
use FreeSense\Firewall\IndividualGatewayRoutes;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\RuleFamily;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Network\Gateways\GatewayGroupGeneration;
use FreeSense\Network\Gateways\GatewayGroupActivation;
use FreeSense\Network\Gateways\GatewayGroupJournal;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Routing\StaticRouteService;
use FreeSense\Network\Routing\StaticRouteReceipt;
use FreeSense\Network\Routing\StaticRouting;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
require __DIR__.'/fixtures/TestPacketFilter.php';
$dir = realpath(sys_get_temp_dir()).'/fs-individual-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet>'
		.'<ipaddrv6>2001:db8:1::1</ipaddrv6><subnetv6>64</subnetv6></lan><wan><enable/><if>em1</if><ipaddr>198.51.100.2</ipaddr>'
		.'<subnet>24</subnet><upstream4>198.51.100.1</upstream4><ipaddrv6>2001:db8:2::2</ipaddrv6><subnetv6>64</subnetv6>'
		.'<upstream6>fe80::1</upstream6></wan></interfaces><routing6><enable/></routing6></freesense>');
	$id = $store->editDocument(static fn(DOMDocument $doc) => StaticRouting::saveGateway($doc,StaticRouting::draft($doc)['revision'],null,
		['name'=>'Alternate','enabled'=>true,'role'=>'wan','address'=>'198.51.100.3'])['id']);
	$doc = $store->document();
	verifyActivation(!isset(GatewayRuleRoutes::individualChoices($store,$doc)[$id]),'A saved gateway became selectable before approval.');
	$definitions = StaticRouting::definitions($doc);
	$links = StaticRouting::gatewayBindings($doc,$definitions);
	$generation = ['definitions'=>$definitions,'routes'=>[],'gateways'=>[$id=>$links[$id]]];
	$receipt = new StaticRouteReceipt($dir);
	$receipt->save(['boot'=>'111.0','active'=>$generation,'previous'=>null,'owned'=>[],'pending'=>null]);
	$devices = IfconfigFixture::collector(static fn(array $args):string=>"em1: flags=8943<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n\tinet 198.51.100.2/24\n");
	$boot = static fn():string=>'112.0';
	$monitor = new GatewayMonitor($store,$dir);
	$cold = IndividualGatewayRoutes::observe($store,$doc,1000,[$id],$monitor,$devices,boot:$boot);
	verifyActivation($cold->routeTo($id,RuleFamily::Ipv4,'fallback') === ' route-to (em1 198.51.100.3)',
		'Before the monitor reports, a policy routed rule must keep its gateway instead of using the default route.');
	$groupId = str_repeat('a',32);
	$group = GatewayGroupGeneration::fromInput(['groups'=>[['id'=>$groupId,'name'=>'OnlyNamed','trigger'=>'down','members'=>[['gateway'=>$id,'tier'=>1]]]],
		'gateways'=>[$id=>['link'=>$links[$id],'monitor_disabled'=>false]],'virtual_ips'=>[]]);
	$groups = new GatewayGroupJournal($dir);
	$groups->update($groups->read()['revision'],static fn()=>$group);
	$selection = (new GatewayGroupActivation($store,$dir,$devices,boot:$boot))->ruleSelection($doc,1000,[$groupId],$group->digest);
	verifyActivation($selection['approval']->digest === $group->digest && $selection['groups'][$groupId]['members'] === [$id],
		'Before the monitor reports, a group rule keeps its approved member even before the route owner starts.');
	(new StaticRouteService($store,boot:$boot))->start($doc);
	verifyActivation($receipt->read()['boot'] === '112.0' && $receipt->read()['active'] === $generation,'Cold boot lost the owner of a named gateway without any static routes.');
	$choices = GatewayRuleRoutes::individualChoices($store,$doc);
	verifyActivation($choices[$id] === ['name'=>'Alternate','family'=>'inet','address'=>'198.51.100.3']
		&& $choices['wan6']['family'] === 'inet6' && $choices['wan4']['family'] === 'inet','Individual addresses or families changed.');
	$bindings = $readings = [];
	foreach ([$id,'wan4','wan6'] as $key) {
		$bindings[$key] = ['link'=>$links[$key],'monitor_disabled'=>false];
		$readings[$key] = ['state'=>'ready','source'=>$key === 'wan6' ? 'fe80::2%em1' : '198.51.100.2'];
	}
	$approval = GatewayGroupGeneration::empty();
	$select = static function(DOMDocument $doc,array $ids,?string $expected=null) use($approval,$bindings,&$readings): GatewayRuleRoutes {
		$wanted = array_flip(array_map(static fn(string $s):string=>substr($s,8),$ids));
		$direct = IndividualGatewayRoutes::fromInput(['bindings'=>array_intersect_key($bindings,$wanted),'readings'=>array_intersect_key($readings,$wanted)]);
		$result = GatewayRuleRoutes::fromSelection($approval,[],$direct);
		if ($expected !== null && $expected !== $result->authorityDigest()) throw new DomainException('Independent approval differs.');
		return $result;
	};
	$backend = new TestPacketFilter();
	$journal = new ActivationJournal($dir);
	$pf = new PolicyActivation($store,$journal,$backend,selectGroups:$select);
	$compile = static fn()=> $store->withLockedDocument(static fn(DOMDocument $doc)=>SavedCandidate::fromDocument($doc,selectGroups:$select));
	$current = static fn()=> $journal->read()['current']['candidate'];
	$rules = new StoredPolicy($store);
	$save = static fn(array $rows):array=>$rules->replace($rules->read()['revision'],$rows)['rules'];
	$pf->apply(hash('sha256',$compile()->text));
	$row = ['enabled'=>true,'action'=>'pass','interface'=>'wan','protocol'=>'udp','source'=>'any','destination'=>'any','destination_port'=>45101,
		'gateway'=>$id,'gateway_unavailable'=>'skip'];
	$ipv6 = array_replace($row,['family'=>'inet6','gateway'=>'wan6','destination_port'=>45102]);
	$plain = array_diff_key(array_replace($row,['destination_port'=>45103]),['gateway'=>true,'gateway_unavailable'=>true]);
	$saved = $save([$row,$ipv6,$plain]);
	$blind = $saved; unset($blind[0]['gateway'],$blind[0]['gateway_unavailable']); $blind[0]['log']=true;
	verifyActivation($save($blind)[0]['gateway'] === $id,'Blind field edit cleared the gateway.');
	$save($saved);
	rejectActivation(fn()=>$save([array_replace($row,['gateway'=>'wan6'])]),InvalidArgumentException::class);
	rejectActivation(fn()=>$save([$row+['gateway_group'=>$id]]),InvalidArgumentException::class);
	$candidate=$compile();
	verifyActivation(str_contains($candidate->text,'route-to (em1 198.51.100.3)') && str_contains($candidate->text,'route-to (em1 fe80::1%em1)')
		&& str_contains($candidate->text,'reply-to (em1 198.51.100.1)'),'Mixed direct, scoped, and implicit decisions were not distinct.');
	verifyActivation(SavedCandidate::fromInput($candidate->ruleRevision,$candidate->natRevision,$candidate->input())->text===$candidate->text,
		'Immutable individual generation did not round-trip.');
	$bad = $candidate->gatewayRoutes->input();
	$bad['individual']['readings']['wan6']['source'] = 'fe80::2%em0';
	rejectActivation(fn()=>GatewayRuleRoutes::fromInput($bad),InvalidArgumentException::class);
	$backend->fault = 'before';
	rejectActivation(fn()=>$pf->apply(hash('sha256',$candidate->text)),Error::class);
	$changed = $generation; $changed['definitions']['gateways'][0]['monitor_disabled'] = true;
	rejectActivation(fn()=>GatewayRuleRoutes::requireNamedOwners($store,$changed),DomainException::class);
	$backend->fault=''; $pf->recover();
	$rename = $generation; $rename['definitions']['gateways'][0]['description']='second uplink';
	GatewayRuleRoutes::requireNamedOwners($store,$rename);
	rejectActivation(fn()=>GatewayRuleRoutes::requireNamedOwners($store,$changed),DomainException::class);
	$wrong = $store->document(); $wrong->getElementsByTagName('upstream6')->item(0)->textContent='fe80::3';
	rejectActivation(fn()=>$candidate->requireAssignments($wrong),DomainException::class);
	$readings[$id]['state']='down'; $pf->reconcileGateways();
	verifyActivation(!str_contains($current()->text,'port 45101')
		&& str_contains($current()->text,'route-to (em1 fe80::1%em1)'),'A measured outage under "skip" must omit only that rule.');
	$readings[$id]=['state'=>'unavailable','source'=>null]; $pf->reconcileGateways();
	verifyActivation(!str_contains($current()->text,'port 45101') && str_contains($current()->text,'port 45103'),'Only the unusable skip row should disappear.');
	$fallback = $saved; $fallback[0]['gateway_unavailable']='fallback'; $save($fallback);
	$fib = $compile(); $pf->apply(hash('sha256',$fib->text));
	verifyActivation(str_contains($current()->text,'port 45101'),'Fallback on an absent link failed.');
	$backend->reset(); $pf->recover();
	$pf->rollback(hash('sha256',$current()->text));
	verifyActivation(!str_contains($current()->text,'port 45101'),'Rollback did not restore the explicit missing-link skip.');
	$cleared = $saved; $cleared[0]['gateway']=''; unset($cleared[0]['gateway_unavailable']);
	verifyActivation(!isset($save($cleared)[0]['gateway']),'Explicit clearing did not restore implicit routing.');
	$save([$plain]); $pf->apply(hash('sha256',$compile()->text));
	GatewayRuleRoutes::requireNamedOwners($store,$changed);
} finally {
	foreach (glob($dir.'/*') as $f) unlink($f);
	rmdir($dir);
}
echo "Individual named and System gateways, family and source scope, missing vs measured loss, PF/FIB fallback, scoped ownership, interrupted/cold recovery, rollback and release passed.\n";
