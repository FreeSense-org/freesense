<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationConflict;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasResolutionInterval;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Aliases\HostnameAliases;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
require __DIR__.'/fixtures/TestPacketFilter.php';
$dir = rtrim(sys_get_temp_dir(),'/').'/freesense-alias-fqdn-'.bin2hex(random_bytes(8));
mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan></interfaces></freesense>');
	$backend = new TestPacketFilter();
	$journal = new ActivationJournal($dir);
	$answer = [];
	$lookups = 0;
	$lookup = static function(array $names) use (&$answer,&$lookups): array {
		$lookups++;
		verifyActivation($names === ['vpn.branch.example'],'Only the confirmed hostname may be queried.');
		return [$names[0]=>$answer];
	};
	$engine = new PolicyActivation($store,$journal,$backend,lookup: $lookup);
	$check = static fn(): SavedCandidate => SavedCandidate::fromDocument($store->document(),lookup: $lookup);
	$digest = static fn(): string => hash('sha256',$check()->text);
	$initial = $digest(); $engine->apply($initial);
	verifyActivation($lookups === 0 && $engine->reconcileHostnames() === null,'Static rules performed a resolver operation.');
	$alias = AliasCatalog::Addresses;
	$put = static fn(string $name,array $members): array => $store->editDocument(static fn(DOMDocument $doc): array =>
		$alias->put($doc,$alias->draft($doc)['revision'],$name,$members));
	$put('Branch',['VPN.Branch.Example.']); $put('Nested',['192.0.2.7','@Branch']);
	$rules = new StoredPolicy($store);
	$rules->replace($rules->read()['revision'],[['enabled'=>true,'action'=>'pass','source'=>'@Nested','destination'=>'any']]);
	rejectActivation(fn()=> $check(),DomainException::class);
	$answer = [4=>['192.0.2.1'],6=>['2001:db8::1']];
	$first = $digest(); $engine->apply($first);
	$reads = $lookups;
	verifyActivation($engine->status()['configured_sha256'] === $first && $reads === $lookups, 'A status read queried DNS.');
	$input = $check()->input();
	verifyActivation($input['tables']['Nested'] === ['192.0.2.1','192.0.2.7','2001:db8::1'],'Nested sources or literal members lost.');
	verifyActivation(SavedCandidate::fromInput($check()->ruleRevision,$check()->natRevision,$input)->text === $check()->text,'Closed replay failed.');
	$put('Unapproved',['outside.example']);
	$answer = [4=>null,6=>[]]; $loads = $backend->loads;
	$next = $engine->reconcileHostnames();
	verifyActivation($journal->read()['current']['candidate']->input()['tables']['Nested'] === ['192.0.2.1','192.0.2.7'],'Family-specific retention failed.');
	$answer = [4=>[],6=>[]]; $engine->reconcileHostnames();
	verifyActivation($journal->read()['current']['sha256'] === $next,'Total DNS failure lost the last known members.');
	$answer = [4=>['192.0.2.9'],6=>[]]; $backend->fault = 'after';
	rejectActivation(fn()=> $engine->reconcileHostnames(),Error::class); $backend->fault = '';
	$engine->recover(); $state = $journal->read(); $after = $state['current']['sha256'];
	verifyActivation($after !== $first && $state['previous']['sha256'] === $initial && $state['pending'] === null
		&& $state['current']['candidate']->input()['tables']['Nested'] === ['192.0.2.7','192.0.2.9'],'Refresh/durable recovery replaced unrelated approval history.');
	$count = $lookups;
	verifyActivation($engine->reconcileHostnames(static fn(): bool => false) === null && $lookups === $count,'Timer did DNS work before due.');
	$old = $backend->native; $backend->native['filter_sha256'] = str_repeat('a',64);
	rejectActivation(fn()=> $engine->reconcileHostnames(),ActivationConflict::class); $backend->native = $old;
	$forged=$input; $forged['tables']['Nested'][]='192.0.2.99';
	rejectActivation(fn()=> SavedCandidate::fromInput($check()->ruleRevision,$check()->natRevision,$forged),InvalidArgumentException::class);
	$engine->rollback($after); verifyActivation($journal->read()['current']['sha256'] === $initial,'Rollback did not restore operator generation.');
	// Changing the timer and DNS answers in a reviewed apply uses two native writes. A later
	// resolver reply or preference edit cannot become part of that interrupted transaction.
	$setTimeout = static fn(int $seconds) => $store->editDocument(static fn(DOMDocument $doc): array =>
		\FreeSense\Network\Gateways\GatewayLoadBalancing::save($doc,\FreeSense\Network\Gateways\GatewayLoadBalancing::draft($doc)['revision'],true,$seconds));
	$engine->rollback($initial);
	$anchor = $journal->read()['current']['sha256'];
	$setTimeout(20); $answer = [4=>['192.0.2.11'],6=>[]];
	$approved = $digest(); $backend->fault = 'before-timeout';
	rejectActivation(fn()=>$engine->apply($approved),Error::class);
	$backend->fault = ''; $setTimeout(7); $answer = [4=>['192.0.2.12'],6=>[]];
	rejectActivation(fn()=>$engine->reconcileHostnames(),ActivationConflict::class);
	$engine->recover(); $firstTimed = $journal->read()['current']['candidate'];
	verifyActivation($firstTimed->sourceTrackingTimeout === 20 && $firstTimed->hostnames->answers['vpn.branch.example'] === ['192.0.2.11']
		&& $backend->native['source_tracking_timeout'] === 20, 'Recovery consumed an unreviewed timer or DNS answer.');
	$engine->reconcileHostnames(); $latest = $journal->read()['current'];
	verifyActivation($latest['candidate']->hostnames->answers['vpn.branch.example'] === ['192.0.2.12']
		&& $latest['candidate']->sourceTrackingTimeout === 20 && $latest['native']['source_tracking_timeout'] === 20,
		'DNS table refresh changed the independently confirmed timer.');
	$engine->rollback($latest['sha256']);
	verifyActivation($journal->read()['current']['sha256'] === $anchor && !isset($backend->native['source_tracking_timeout']),
		'Rollback did not recover the previous timeout and DNS bindings together.');
	$clock = 121; $ticks = [];
	\FreeSense\Dns\ResolutionSchedule::minute(static function () use (&$clock,&$ticks): int {
		$ticks[] = $clock; return $clock + 14;
	}, static function () use (&$clock): int { return $clock; }, static function (int $seconds) use (&$clock): void { $clock += $seconds; });
	verifyActivation($ticks === [121,135,149,163,177], 'Cron missed a sub-minute interval or crossed the next cron boundary.');
	$interval = AliasResolutionInterval::snapshot($store->document());
	$saved=$store->editDocument(static fn(DOMDocument $doc): array=>AliasResolutionInterval::save($doc,$interval['revision'],120));
	verifyActivation($saved['seconds'] === 120 && $saved === AliasResolutionInterval::snapshot($store->document()),'Interval roundtrip failed.');
	rejectActivation(fn()=>AliasResolutionInterval::save($store->document(),$interval['revision'],60),DomainException::class);
	echo "Approved hostname alias refresh, bounded lookup, retained membership, crash recovery and operator rollback passed.\n";
} finally {
	foreach (glob($dir.'/*') as $file) if (is_file($file)) unlink($file);
	rmdir($dir);
}
