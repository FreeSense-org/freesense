<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\GatewayRuleRoutes;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Network\Gateways\GatewayGroupGeneration;
use FreeSense\Network\Gateways\GatewayGroupJournal;
use FreeSense\Network\Gateways\GatewayGroupActivation;
use FreeSense\Network\Gateways\GatewayGroups;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';
require __DIR__.'/fixtures/TestPacketFilter.php';
$dir = realpath(sys_get_temp_dir()).'/fs-rule-group-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		.'<wan><enable/><if>em1</if><ipaddr>198.51.100.2</ipaddr><subnet>24</subnet><upstream4>198.51.100.1</upstream4></wan>'
		.'</interfaces></freesense>');
	$groupFields = ['name'=>'Edge','trigger'=>'down','members'=>[['gateway'=>'wan4','tier'=>1]]];
	$id = $store->editDocument(static fn(DOMDocument $doc): string => GatewayGroups::save($doc,GatewayGroups::draft($doc)['revision'],null,$groupFields)['id']);
	$catalog = ['groups'=>[['id'=>$id,'name'=>'Edge','trigger'=>'down','members'=>[['gateway'=>'wan4','tier'=>1]]]],
		'gateways'=>['wan4'=>['link'=>['gateway'=>'198.51.100.1','role'=>'wan','device'=>'em1','primary'=>'198.51.100.2','prefix'=>24],
			'monitor_disabled'=>false]],'virtual_ips'=>[]];
	$approval = GatewayGroupGeneration::fromInput($catalog);
	$groupJournal = new GatewayGroupJournal($dir);
	$groupJournal->update($groupJournal->read()['revision'],static fn()=>$approval);
	$owner = new GatewayGroupActivation($store);
	$changeGroup = static fn(string $trigger) => $store->editDocument(static fn(DOMDocument $doc) =>
		GatewayGroups::save($doc,GatewayGroups::draft($doc)['revision'],$id,array_replace($groupFields,['trigger'=>$trigger])));
	$approveGroup = static fn()=> $store->withLockedDocument(static fn(DOMDocument $doc)=>$owner->apply($doc,GatewayGroups::draft($doc)['revision'],$owner->status($doc)['revision']));
	$rollbackGroup = static fn()=> $store->withLockedDocument(static fn(DOMDocument $doc)=>$owner->rollback($doc,$owner->status($doc)['revision']));
	$selected = ['wan4'=>'198.51.100.2'];
	$probe = static function(DOMDocument $doc,array $ids,?string $expected = null) use ($store,$id,&$selected,$groupJournal): GatewayRuleRoutes {
		$lock = fopen($store->directory.'/config.lock','r+');
		try { verifyActivation(!flock($lock,LOCK_EX|LOCK_NB),'Group observations escaped the caller configuration lock.'); } finally { fclose($lock); }
		$view = $groupJournal->read()['approved']->referenced($ids);
		if ($expected !== null && $expected !== $view->digest) throw new DomainException('The approved group changed.');
		return GatewayRuleRoutes::fromInput(['approval'=>$view->input(),'selected'=>[$id=>$selected]]);
	};
	$rules = new StoredPolicy($store);
	$journal = new ActivationJournal($dir);
	$backend = new TestPacketFilter();
	$pf = new PolicyActivation($store,$journal,$backend,selectGroups:$probe);
	$compile = static fn() => $store->withLockedDocument(static fn(DOMDocument $doc) => SavedCandidate::fromDocument($doc,selectGroups:$probe));
	$check = static fn() => hash('sha256',$compile()->text);
	$current = static fn() => $journal->read()['current']['candidate'];
	$save = static fn(array $rows): array => $rules->replace($rules->read()['revision'],$rows);
	$base = $check(); $pf->apply($base);
	$row = ['enabled'=>true,'action'=>'pass','interface'=>'wan','protocol'=>'udp','source'=>'any','destination'=>'192.0.2.3',
		'destination_port'=>5022,'gateway_group'=>$id,'gateway_unavailable'=>'fallback'];
	$control = ['enabled'=>true,'action'=>'pass','interface'=>'wan','protocol'=>'tcp','source'=>'any','destination'=>'192.0.2.4','destination_port'=>6022];
	$initial = $save([$row,$control])['rules'];
	$active = $check(); $candidate = $compile();
	verifyActivation(str_contains($candidate->text,'on em1 route-to (em1 198.51.100.1) inet proto udp')
		&& str_contains($candidate->text,'on em1 reply-to (em1 198.51.100.1) inet proto tcp'),'Explicit route replaced the wrong return decision.');
	verifyActivation($candidate->input() === SavedCandidate::fromInput($candidate->ruleRevision,$candidate->natRevision,$candidate->input())->input(),
		'Journal round trip changed input.');
	$copy = $initial; unset($copy[0]['gateway_group'],$copy[0]['gateway_unavailable']); $copy[0]['log'] = true;
	$kept = $save($copy)['rules']; verifyActivation($kept[0]['gateway_group'] === $id,'Blind edit removed the reviewed gateway.');
	unset($kept[0]['log']); $save($kept);
	$selected = [];
	rejectActivation(fn()=>$pf->apply($active),DomainException::class);
	$selected = ['wan4'=>'198.51.100.2'];
	$backend->fault='before'; rejectActivation(fn()=>$pf->apply($active),Error::class); $backend->fault='';
	$changeGroup('downloss'); rejectActivation($approveGroup,DomainException::class); rejectActivation($rollbackGroup,DomainException::class);
	$changeGroup('down'); $pf->recover();
	$changeGroup('downloss'); rejectActivation($approveGroup,DomainException::class);
	$changeGroup('down');
	$unrelated = $store->editDocument(static fn(DOMDocument $doc) => GatewayGroups::save($doc,GatewayGroups::draft($doc)['revision'],null,
		['name'=>'Disjoint','members'=>[['gateway'=>'wan4','tier'=>1]]])['id']);
	$approveGroup(); $rollbackGroup();
	$store->editDocument(static fn(DOMDocument $doc) => GatewayGroups::remove($doc,GatewayGroups::draft($doc)['revision'],$unrelated));
	verifyActivation($current()->gatewayRoutes->approval->digest === $approval->digest,'Unrelated group approval changed the firewall owner.');
	verifyActivation($journal->read()['previous']['sha256'] === $base,'Initial rollback slot changed.');
	$draft = $initial; $draft[0]['destination_port']=5099; $save($draft);
	$selected = [];
	$fallback = $pf->reconcileGateways();
	verifyActivation($active !== $fallback && str_contains($current()->text,'on em1 inet proto udp') && str_contains($current()->text,'port 5022')
		&& !str_contains($current()->text,'port 5099') && !str_contains(withoutHostDefaults($current()->text),' route-to '),
			'Health transition included a draft or retained the dead path.');
	verifyActivation($journal->read()['previous']['sha256'] === $base && !$backend->retiredLabels,'Health change displaced rollback or killed states.');
	$loads = $backend->loads;
	$pf->reconcileGateways(); verifyActivation($backend->loads === $loads,'Equivalent observations reloaded PF.');
	$skip = $initial; $skip[0]['gateway_unavailable']='skip'; $save($skip);
	$skipHash = $check(); $pf->apply($skipHash);
	verifyActivation(!str_contains($current()->text,'port 5022') && str_contains($current()->text,'port 6022'),'Skip affected a later independent rule.');
	$selected = ['wan4'=>'198.51.100.2'];
	$backend->fault = 'before';
	rejectActivation(fn()=>$pf->reconcileGateways(),Error::class);
	$backend->fault='';
	$pf->recover();
	verifyActivation(str_contains(withoutHostDefaults($current()->text),'route-to (em1 198.51.100.1)'),'Interrupted route selection was not recovered.');
	$selected = [];
	$backend->reset(); $pf->recover();
	verifyActivation(!str_contains($current()->text,'port 5022'),'Cold restore reopened a previously healthy route.');
	$rollback = $pf->rollback($journal->read()['current']['sha256']);
	verifyActivation($rollback === $fallback && str_contains($current()->text,'port 5022')
		&& !str_contains(withoutHostDefaults($current()->text),' route-to '),'Rollback recovered the wrong binding or all-down action.');
	$foreign = $backend->nativeForText("external\n"); $backend->native = $foreign; $selected = ['wan4'=>'198.51.100.2'];
	rejectActivation(fn()=>$pf->reconcileGateways(),ActivationConflict::class);
	verifyActivation($backend->native === $foreign,'Gateway observer took over a foreign native PF.');
	$fixed = $initial; $fixed[0]['gateway_group']='';unset($fixed[0]['gateway_unavailable']); $cleared = $save($fixed)['rules'];
	verifyActivation(!isset($cleared[0]['gateway_group']) && !isset($compile()->input()['gateway_routes']),'Default selection failed to clear the reviewed route.');
	$toggle = static fn(bool $sticky)=>$store->editDocument(static fn(DOMDocument $doc)=>
		\FreeSense\Network\Gateways\GatewayLoadBalancing::save($doc,\FreeSense\Network\Gateways\GatewayLoadBalancing::draft($doc)['revision'],$sticky));
	$backend->reset(); $pf->recover();
	$save($initial);
	$toggle(true); $sticky = $compile(); $pf->apply(hash('sha256',$sticky->text));
	verifyActivation($current()->gatewayRoutes->sticky,'Reviewed System sticky selection did not enter the journal.');
	$toggle(false); $selected = []; $pf->reconcileGateways();
	verifyActivation($current()->gatewayRoutes->sticky,'A saved preference changed the confirmed gateway generation.');
	$off=$compile(); $pf->apply(hash('sha256',$off->text));
	verifyActivation(!$current()->gatewayRoutes->sticky,'Explicitly reviewed sticky off did not apply.');
	$pf->rollback(hash('sha256',$current()->text));
	verifyActivation($current()->gatewayRoutes->sticky,'Sticky rollback read from an unrelated saved preference.');
	// An interrupted DNS update cannot smuggle a newly observed gateway selection into the pending DNS receipt.
	$store->editDocument(static function (DOMDocument $doc): void {
		$aliases = \FreeSense\Firewall\Aliases\AliasCatalog::Addresses;
		$aliases->put($doc,$aliases->draft($doc)['revision'],'BranchName',['branch.example']);
	});
	$combined = $initial; $combined[0]['source'] = '@BranchName'; $save($combined);
	$ip = '192.0.2.4';
	$lookup = static function (array $names) use (&$ip): array { return [$names[0]=>[4=>[$ip],6=>[]]]; };
	$withDns = new PolicyActivation($store,$journal,$backend,selectGroups:$probe,lookup:$lookup);
	$selected = ['wan4'=>'198.51.100.2'];
	$generation = $store->withLockedDocument(static fn(DOMDocument $doc) => SavedCandidate::fromDocument($doc,selectGroups:$probe,lookup:$lookup));
	$withDns->apply(hash('sha256',$generation->text));
	$beforeDns = $journal->read()['previous']['sha256'];
	$ip = '192.0.2.7'; $backend->fault='before';
	rejectActivation(fn()=>$withDns->reconcileHostnames(),Error::class);
	$backend->fault=''; $selected = []; $withDns->recover();
	verifyActivation($current()->hostnames->answers['branch.example'] === ['192.0.2.4'] && !str_contains(withoutHostDefaults($current()->text),'route-to '),
		'Gateway recovery combined an uninstalled DNS update with a different next hop.');
	$withDns->reconcileHostnames();
	verifyActivation($current()->hostnames->answers['branch.example'] === ['192.0.2.7'] && $journal->read()['previous']['sha256'] === $beforeDns,
		'Independent DNS refresh displaced gateway recovery or the operator rollback slot.');
	// Recover a crash after new rule bytes are already live, with a simultaneous measured uplink loss.
	$save($initial); $selected = ['wan4'=>'198.51.100.2'];
	$timeout = static fn(int $seconds) => $store->editDocument(static fn(DOMDocument $doc) =>
		\FreeSense\Network\Gateways\GatewayLoadBalancing::save($doc,\FreeSense\Network\Gateways\GatewayLoadBalancing::draft($doc)['revision'],true,$seconds));
	$timeout(20); $backend->fault='before-timeout';
	rejectActivation(fn()=>$pf->apply($check()),Error::class);
	$selected = []; $timeout(7); $backend->fault=''; $pf->recover();
	verifyActivation($current()->sourceTrackingTimeout === 20 && $backend->native['source_tracking_timeout'] === 20
		&& !str_contains(withoutHostDefaults($current()->text),' route-to ') && $compile()->sourceTrackingTimeout === 7,
		'Interrupted gateway routing lost the reviewed timer, consumed a later draft or retained a dead path.');
	$kill = $catalog; $kill['groups'][0]['keep_failover_states']='kill';$killApproval=GatewayGroupGeneration::fromInput($kill);
	$groupJournal->update($groupJournal->read()['revision'],static fn()=>$killApproval);
	rejectActivation(fn()=>$save($initial),InvalidArgumentException::class);
	foreach ([['gateway_group'=>$id],['gateway_unavailable'=>'skip'],['gateway_group'=>$id,'gateway_unavailable'=>'block']] as $bad) {
		rejectActivation(fn()=>$save([$control+$bad]),InvalidArgumentException::class);
	}
} finally {
	foreach (glob($dir.'/*') as $f) unlink($f); rmdir($dir);
}
echo "Firewall group review, durable binding, blind edit, PF ownership, later rules, independent return, fresh failover, interrupted and cold recovery, rollback, explicit clearing and state-retention contract passed.\n";
