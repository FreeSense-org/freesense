<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Nat\OutboundMappings;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
require __DIR__.'/fixtures/TestPacketFilter.php';
$dir = rtrim(sys_get_temp_dir(),'/').'/fs-hostname-nat-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		.'<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></wan></interfaces></freesense>');
	$answers = ['branch.test'=>'203.0.113.2','backup.test'=>'203.0.113.34','local.test'=>'192.0.2.2'];
	$lookups = 0;
	$lookup = static function(array $names) use (&$answers,&$lookups): array {
		verifyActivation($names === ['backup.test','branch.test','local.test'], 'Inactive names queried or one semantic generation was split across DNS batches.');
		$lookups++; $out = [];
		foreach ($names as $name) $out[$name] = [4=>isset($answers[$name]) ? [$answers[$name]] : [], 6=>['2001:db8::2']];
		return $out;
	};
	$journal = new ActivationJournal($dir); $kernel = new TestPacketFilter();
	$engine = new PolicyActivation($store,$journal,$kernel,lookup:$lookup);
	$compile = static fn(): SavedCandidate => SavedCandidate::fromDocument($store->document(),lookup:$lookup);
	$baseline = hash('sha256',$compile()->text); $engine->apply($baseline);
	$names = AliasCatalog::Addresses;
	$set = static fn(string $alias,array $members) => $store->editDocument(static fn(DOMDocument $doc) =>
		$names->put($doc,$names->draft($doc)['revision'],$alias,$members));
	$set('Leaf',['branch.test']); $set('Remote',['@Leaf']); $set('Other',['backup.test']); $set('LocalSite',['local.test']); $set('Unused',['unused.test']);
	$rule = ['enabled'=>true,'action'=>'pass','protocol'=>'udp','source'=>'@Remote','destination'=>'any'];
	$policy = new StoredPolicy($store); $policy->replace($policy->read()['revision'],[$rule]);
	$forward = ['id'=>str_repeat('a',32),'enabled'=>true,'protocol'=>'tcp/udp','source'=>'@Remote','public_port'=>21510,'target'=>'192.0.2.2','target_port'=>31510];
	$other = array_replace($forward,['id'=>str_repeat('b',32),'source'=>'@Other','target'=>'192.0.2.3']);
	$forwards = static fn(array $rows) => $store->editDocument(static fn(DOMDocument $doc) => PortForwards::replace($doc,PortForwards::draft($doc)['revision'],$rows));
	rejectActivation(fn()=>$forwards([$forward,array_replace($other,['enabled'=>false])]),InvalidField::class);
	rejectActivation(fn()=>$forwards([$forward,array_replace($other,['source'=>'any'])]),InvalidField::class);
	$forwards([$forward,$other,array_replace($other,['id'=>str_repeat('c',32),'enabled'=>false,'source'=>'@Unused','public_port'=>21600])]);
	$out = ['id'=>str_repeat('d',32),'enabled'=>true,'action'=>'no_nat','protocol'=>'udp','source'=>'@LocalSite','destination'=>'@Remote'];
	$saveNat = static fn(array $rows) => $store->editDocument(static fn(DOMDocument $doc) => OutboundMappings::save($doc,OutboundMappings::draft($doc)['revision'],'hybrid',$rows));
	$saveNat([$out]);
	verifyActivation($lookups===0,'Editing a draft caused a DNS query.');
	$first = $compile(); $review = hash('sha256',$first->text);
	verifyActivation($lookups===1 && count($first->tables)===3 && str_contains($first->text,'rdr on em1')
		&& str_contains($first->text,'no nat on em1'),'Forward, translation and filtering must share exactly three roots and one query.');
	$engine->apply($review); $before=$journal->read(); $native=$kernel->native;
	$approved=$before['current']['candidate'];
	$proofs=$first->forwards->proofs();
	$answers['branch.test']=$answers['backup.test'];
	rejectActivation(fn()=>$engine->reconcileHostnames(),InvalidField::class); rejectActivation(fn()=>$compile(),InvalidField::class);
	verifyActivation($journal->read()['pending']===null && $journal->read()['current']['sha256']===$review && $kernel->native===$native,'Colliding DNS answer changed confirmed PF.');
	unset($answers['branch.test']);
	rejectActivation(fn()=>$engine->reconcileHostnames(),InvalidArgumentException::class);
	verifyActivation($kernel->native === $native,'IPv6-only answer opened an IPv4 translation.');
	$answers['branch.test']='203.0.113.35'; $answers['local.test']='192.0.2.3';
	$saveNat([]); $forwards([]);
	$kernel->fault='after'; rejectActivation(fn()=>$engine->reconcileHostnames(),Error::class); $kernel->fault='';
	$after=$engine->recover(); $candidate=$journal->read()['current']['candidate'];
	verifyActivation($after!==$review && $candidate->forwards->proofs()===$proofs && $candidate->tables[AliasTables::nativeName('Remote')]===['2001:db8::2','203.0.113.35']
		&& $candidate->translation->tables->members['LocalSite']===['192.0.2.3','2001:db8::2'] && $journal->read()['previous']['sha256']===$baseline,
		'Rebinding lost an owner, absorbed a draft, changed the redirect proof or displaced rollback.');
	$input=$candidate->input();
	verifyActivation(SavedCandidate::fromInput($approved->ruleRevision,$approved->natRevision,$input)->text===$candidate->text,'The journal must reproduce NAT without DNS.');
	$bad=$input; $bad['nat']['addresses']['Remote']=['203.0.113.50'];
	rejectActivation(fn()=>SavedCandidate::fromInput($approved->ruleRevision,$approved->natRevision,$bad),InvalidArgumentException::class);
	verifyActivation($engine->rollback($after)===$baseline,'An automatic DNS update displaced operator rollback.');
	echo "Hostname NAT shared one resolution across forwarding and ordered outbound translation, safely refused collisions, retained grants and recovered the reviewed mappings.\n";
} finally {
	foreach (glob($dir.'/*') as $path) if (is_file($path)) unlink($path);
	rmdir($dir);
}
