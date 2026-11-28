<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/** Create reviewed decisions through their real System owners inside the private route-groups fixture. */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Network\Gateways\GatewayGroupActivation;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Routing\StaticRouting;
require '/usr/local/FreeSense/autoload.php';
if (PHP_OS !== 'FreeBSD' || trim((string)shell_exec('/sbin/sysctl -n security.jail.jailed')) !== '1') exit(64);
$store = new ConfigurationStore('/cfg');
if ($argv[1] === 'earlier-boot') {
	$receipt = new \FreeSense\Network\Routing\StaticRouteReceipt('/cfg');
	$record = $receipt->read();
	if (!$record['active']['gateways'] || $record['active']['routes'] || $record['pending'] !== null) throw new RuntimeException('Expected only a confirmed named gateway.');
	$record['boot']='1.0';
	$receipt->save($record);
	exit;
}
if ($argv[1] === 'timeout-hostnames') {
	$alias = \FreeSense\Firewall\Aliases\AliasCatalog::Addresses;
	$store->editDocument(static fn(DOMDocument $doc) => $alias->put($doc,$alias->draft($doc)['revision'],'TimedBranch',['timed.branch.example']));
	$rules = new StoredPolicy($store); $draft = $rules->read();
	$rules->replace($draft['revision'],[...$draft['rules'],['enabled'=>true,'action'=>'block','source'=>'@TimedBranch','destination'=>'any']]);
	$answer = '192.0.2.44';
	$lookup = static function(array $names) use (&$answer): array {
		if ($names !== ['timed.branch.example']) throw new RuntimeException('Unexpected fixture DNS query.');
		return [$names[0]=>[4=>[$answer],6=>[]]];
	};
	$journal = new \FreeSense\Firewall\Activation\ActivationJournal('/cfg');
	$runtime = new \FreeSense\Firewall\Activation\FsFilterRuntime();
	$owner = new \FreeSense\Firewall\Activation\PolicyActivation($store,$journal,$runtime,lookup:$lookup);
	$observe = \FreeSense\Firewall\GatewayRuleRoutes::observer($store);
	$review = $store->withLockedDocument(static fn(DOMDocument $doc) => \FreeSense\Firewall\Activation\SavedCandidate::fromDocument($doc,selectGroups:$observe,lookup:$lookup));
	$owner->apply(hash('sha256',$review->text));
	$before = $runtime->inspect();
	if (($before['source_tracking_timeout'] ?? 0) !== 20) throw new RuntimeException('The hostname rule lost the approved timeout.');
	$store->editDocument(static fn(DOMDocument $doc) => \FreeSense\Network\Gateways\GatewayLoadBalancing::save($doc,
		\FreeSense\Network\Gateways\GatewayLoadBalancing::draft($doc)['revision'],true,7));
	$answer = '192.0.2.45'; $owner->reconcileHostnames();
	$after = $runtime->inspect(); $active = $journal->read()['current']['candidate'];
	$name = \FreeSense\Firewall\Aliases\AliasTables::nativeName('TimedBranch');
	if (($after['source_tracking_timeout'] ?? 0) !== 20 || $active->sourceTrackingTimeout !== 20 || $active->hostnames->answers['timed.branch.example'] !== [$answer]
		|| ($before['tables'][$name]['members_sha256'] ?? null) !== \FreeSense\Firewall\Activation\FsFilterFingerprint::members(['192.0.2.44'])
		|| ($after['tables'][$name]['members_sha256'] ?? null) !== \FreeSense\Firewall\Activation\FsFilterFingerprint::members([$answer])) {
		throw new RuntimeException('Kernel alias membership or the reviewed timer changed unexpectedly.');
	}
	echo "Confirmed DNS-table update .44 to .45 retained the 20-second kernel timeout with a saved 7-second draft.\n";
	exit;
}
if ($argv[1] === 'weight-guard') {
	$store->withLockedDocument(static function(DOMDocument $doc) use($store): void {
		$service = new \FreeSense\Network\Routing\StaticRouteService($store);
		$copy = clone $doc;
		$draft = StaticRouting::draft($copy);
		$row = array_column($draft['gateways'],null,'name')['Alt4']; $id = $row['id']; unset($row['id']); $row['weight'] = 2;
		$revision = StaticRouting::saveGateway($copy,$draft['revision'],$id,$row)['revision'];
		try {
			$service->apply($copy,$revision,'gateways');
			throw new RuntimeException('Static owner replaced a currently bound member weight.');
		} catch (DomainException $e) {
			if (!str_contains($e->getMessage(),'changing an approved member weight')) throw $e;
		}
		try {
			$service->rollback($doc,$service->status('gateways')['active'],'gateways');
			throw new RuntimeException('Static owner rolled back a currently bound member weight.');
		} catch (DomainException $e) {
			if (!str_contains($e->getMessage(),'affected gateway group rules') && !str_contains($e->getMessage(),'affected individual gateway rules')) throw $e;
		}
	});
	echo "Static gateway owner refused weighted rollback under the active group.\n";
	exit;
}
if ($argv[1] === 'weighted-groups') {
	$store->editDocument(static function(DOMDocument $doc): array {
		$draft = StaticRouting::draft($doc);
		$row = array_column($draft['gateways'],null,'name')['Alt4'];
		$id = $row['id']; unset($row['id']); $row['weight'] = 3;
		StaticRouting::saveGateway($doc,$draft['revision'],$id,$row);
		$v6 = StaticRouting::saveGateway($doc,StaticRouting::draft($doc)['revision'],null,[
			'name'=>'Alt6','role'=>'lan','address'=>'fe80::9','enabled'=>true,'weight'=>3])['id'];
		return GatewayGroups::save($doc,GatewayGroups::draft($doc)['revision'],null,['name'=>'Weighted6','members'=>[
			['gateway'=>'wan6','tier'=>1],['gateway'=>$v6,'tier'=>1]]]);
	});
	$store->withLockedDocument(static function(DOMDocument $doc) use($store): void {
		(new \FreeSense\Network\Routing\StaticRouteService($store))->apply($doc,StaticRouting::draft($doc)['revision'],'gateways');
		$service = new GatewayGroupActivation($store);
		$service->apply($doc,GatewayGroups::draft($doc)['revision'],$service->status($doc)['revision']);
	});
	$id = array_column(GatewayGroups::draft($store->document())['groups'],'id','name')['Weighted6'];
	$policy = new StoredPolicy($store); $saved = $policy->read();
	$row = ['enabled'=>true,'action'=>'pass','interface'=>'opt1','family'=>'inet6','protocol'=>'tcp/udp','source'=>'any','destination'=>'2001:db8:98::7',
		'destination_port'=>5103,'gateway_group'=>$id,'gateway_unavailable'=>'skip'];
	$policy->replace($saved['revision'],[...$saved['rules'],$row]);
	exit;
}
if ($argv[1] === 'groups') {
	$store->editDocument(static function(DOMDocument $doc): array {
		$named = array_column(StaticRouting::definitions($doc)['gateways'],null,'name');
		$alternate = $named['Alt4']['id'];
		foreach (['PrimaryB'=>[[$alternate,1],['wan4',2]],'Equal'=>[['wan4',1],[$alternate,1]],'ScopedWan'=>[['wan6',1]]] as $name=>$members) {
			GatewayGroups::save($doc,GatewayGroups::draft($doc)['revision'],null,['name'=>$name,'trigger'=>'downloss','keep_failover_states'=>'keep',
				'members'=>array_map(static fn(array $m): array => ['gateway'=>$m[0],'tier'=>$m[1]],$members)]);
		}
		return [];
	});
	$store->withLockedDocument(static function(DOMDocument $doc) use($store): void {
		$owner = new GatewayGroupActivation($store);
		$owner->apply($doc,GatewayGroups::draft($doc)['revision'],$owner->status($doc)['revision']);
	});
	exit;
}
if ($argv[1] === 'guard') {
	$owner = new GatewayGroupActivation($store);
	$approve = static fn()=> $store->withLockedDocument(static fn(DOMDocument $doc)=>$owner->apply($doc,GatewayGroups::draft($doc)['revision'],$owner->status($doc)['revision']));
	$rollback = static fn()=> $store->withLockedDocument(static fn(DOMDocument $doc)=>$owner->rollback($doc,$owner->status($doc)['revision']));
	$deny = static function(callable $operation): void {
		try { $operation(); }
		catch (DomainException $refusal) { if (str_contains($refusal->getMessage(),'affected firewall gateway rules')) return; throw $refusal; }
		throw new RuntimeException('An active rule lost its independent gateway approval.');
	};
	$deny($rollback);
	$add = $store->editDocument(static fn(DOMDocument $doc) => GatewayGroups::save($doc,GatewayGroups::draft($doc)['revision'],null,
		['name'=>'Disjoint','members'=>[['gateway'=>'wan4','tier'=>1]]])['id']);
	$approve(); $rollback();
	$store->editDocument(static fn(DOMDocument $doc)=>GatewayGroups::remove($doc,GatewayGroups::draft($doc)['revision'],$add));
	$edit = static function(string $trigger) use($store): void {
		$store->editDocument(static function(DOMDocument $doc) use($trigger): void {
			$draft = GatewayGroups::draft($doc);
			$row = array_column($draft['groups'],null,'name')['PrimaryB']; $id = $row['id']; unset($row['id']); $row['trigger']=$trigger;
			GatewayGroups::save($doc,$draft['revision'],$id,$row);
		});
	};
	$edit('down'); $deny($approve); $edit('downloss');
	$editMonitor = static fn(bool $disabled) => $store->editDocument(static function(DOMDocument $doc) use($disabled): array {
		$draft = StaticRouting::draft($doc);
		$row = array_column($draft['gateways'],null,'name')['Alt4']; $id = $row['id']; unset($row['id']); $row['monitor_disabled']=$disabled;
		return StaticRouting::saveGateway($doc,$draft['revision'],$id,$row);
	});
	$editMonitor(true);
	try {
		$store->withLockedDocument(static fn(DOMDocument $doc)=>(new \FreeSense\Network\Routing\StaticRouteService($store))
			->apply($doc,StaticRouting::draft($doc)['revision'],'gateways'));
		throw new RuntimeException('An active direct rule lost its approved monitor choice.');
	} catch (DomainException $e) {
		if (!str_contains($e->getMessage(),'individual gateway rules')) throw $e;
	}
	$editMonitor(false);
	echo "Direct gateway owner refused reapproval of the changed monitoring choice under active PF.\n";
	echo "Active group change and group rollback refused; draft edits and independent group approval and rollback passed.\n";
	exit;
}
if ($argv[1] === 'rules') {
	$ids = array_column(GatewayGroups::draft($store->document())['groups'],'id','name');
	$policy = new StoredPolicy($store); $current = $policy->read(); $rows = $current['rules'];
	foreach ([
		[5101,'inet','PrimaryB','fallback'],[5102,'inet','PrimaryB','skip'],[5103,'inet','Equal','fallback'],
		[5101,'inet6','ScopedWan','fallback'],[5104,'inet',null,null],[5104,'inet6',null,null],
	] as [$port,$family,$name,$unavailable]) {
		$row = ['enabled'=>true,'action'=>'pass','family'=>$family,'protocol'=>'tcp/udp','source'=>'any',
			'destination'=>$family==='inet' ? '203.0.113.7' : '2001:db8:99::7','destination_port'=>$port];
		if ($name !== null) $row += ['gateway_group'=>$ids[$name],'gateway_unavailable'=>$unavailable];
		$rows[] = $row;
	}
	$alternate = array_column(StaticRouting::definitions($store->document())['gateways'],'id','name')['Alt4'];
	foreach ([[5105,'inet',$alternate,'skip'],[5106,'inet',$alternate,'fallback'],[5105,'inet6','wan6','skip']] as [$port,$family,$gateway,$action]) {
		$rows[] = ['enabled'=>true,'action'=>'pass','family'=>$family,'protocol'=>'tcp/udp','source'=>'any',
			'destination'=>$family === 'inet' ? '203.0.113.7' : '2001:db8:99::7','destination_port'=>$port,'gateway'=>$gateway,'gateway_unavailable'=>$action];
	}
	$policy->replace($current['revision'],$rows); exit;
}
exit(64);
